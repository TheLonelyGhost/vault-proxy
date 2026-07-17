package autoauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/metrics"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

type Client interface {
	Login(ctx context.Context, mountPath string, payload any) (*vaultclient.Response, error)
	TokenLookup(ctx context.Context, token string) (*vaultclient.Response, error)
	TokenRenewSelf(ctx context.Context, token string, increment string) (*vaultclient.Response, error)
}

type Sink interface {
	WriteToken(ctx context.Context, token string) error
}

type Runner struct {
	client      Client
	store       *TokenStore
	method      Method
	sinks       []Sink
	exitOnErr   bool
	reauth      bool
	backoffMin  time.Duration
	backoffMax  time.Duration
	renewBefore time.Duration
	reauthEvery time.Duration
	metrics     *metrics.Counters
	mu          sync.Mutex
	current     AuthResult
}

type Options struct {
	Client      Client
	Store       *TokenStore
	Config      *config.AutoAuthConfig
	Sinks       []Sink
	BackoffMin  time.Duration
	BackoffMax  time.Duration
	RenewBefore time.Duration
	ReauthEvery time.Duration
	Metrics     *metrics.Counters
}

type AuthResult struct {
	Token         string
	Renewable     bool
	LeaseDuration time.Duration
	Fingerprint   string
}

type Method interface {
	Authenticate(ctx context.Context, client Client) (AuthResult, error)
	Fingerprint() (string, error)
}

func NewRunner(options Options) (*Runner, error) {
	if options.Client == nil {
		return nil, errors.New("auto-auth client is required")
	}
	if options.Store == nil {
		options.Store = &TokenStore{}
	}
	if options.Config == nil || len(options.Config.Methods) == 0 {
		return nil, errors.New("auto-auth method is required")
	}
	method, err := NewMethod(options.Config.Methods[0])
	if err != nil {
		return nil, err
	}
	if methodMin := durationOption(options.Config.Methods[0].Options, "min_backoff"); methodMin > 0 && options.BackoffMin <= 0 {
		options.BackoffMin = methodMin
	}
	if methodMax := durationOption(options.Config.Methods[0].Options, "max_backoff"); methodMax > 0 && options.BackoffMax <= 0 {
		options.BackoffMax = methodMax
	}
	if options.BackoffMin <= 0 {
		options.BackoffMin = time.Second
	}
	if options.BackoffMax <= 0 {
		options.BackoffMax = 5 * time.Minute
	}
	if options.RenewBefore <= 0 {
		options.RenewBefore = time.Minute
	}
	if options.ReauthEvery <= 0 {
		options.ReauthEvery = time.Second
	}
	return &Runner{
		client:      options.Client,
		store:       options.Store,
		method:      method,
		sinks:       options.Sinks,
		exitOnErr:   boolValue(options.Config.ExitOnErr) || boolOption(options.Config.Methods[0].Options, "exit_on_err"),
		reauth:      boolValue(options.Config.EnableReauthOnNewCredentials),
		backoffMin:  options.BackoffMin,
		backoffMax:  options.BackoffMax,
		renewBefore: options.RenewBefore,
		reauthEvery: options.ReauthEvery,
		metrics:     options.Metrics,
	}, nil
}

func (r *Runner) Run(ctx context.Context) error {
	backoff := r.backoffMin
	for {
		result, err := r.AuthenticateOnce(ctx)
		if err == nil {
			if result.Renewable {
				return r.renewLoop(ctx, result)
			}
			if r.reauth {
				return r.reauthLoop(ctx)
			}
			return nil
		}
		if r.exitOnErr {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > r.backoffMax {
			backoff = r.backoffMax
		}
	}
}

func (r *Runner) AuthenticateOnce(ctx context.Context) (AuthResult, error) {
	result, err := r.method.Authenticate(ctx, r.client)
	if err != nil {
		r.addAuthFailure()
		return AuthResult{}, err
	}
	if result.Token == "" {
		r.addAuthFailure()
		return AuthResult{}, errors.New("auto-auth response did not include token")
	}
	for _, sink := range r.sinks {
		if err := sink.WriteToken(ctx, result.Token); err != nil {
			r.addAuthFailure()
			return AuthResult{}, err
		}
	}
	r.store.Set(result.Token)
	r.mu.Lock()
	r.current = result
	r.mu.Unlock()
	r.addAuthSuccess()
	return result, nil
}

func (r *Runner) ReauthenticateIfCredentialsChanged(ctx context.Context) (bool, error) {
	_, changed, err := r.reauthenticateIfChanged(ctx)
	return changed, err
}

func (r *Runner) renewLoop(ctx context.Context, result AuthResult) error {
	for {
		if !result.Renewable {
			if r.reauth {
				return r.reauthLoop(ctx)
			}
			return nil
		}
		wait := result.LeaseDuration - r.renewBefore
		if wait <= 0 {
			wait = result.LeaseDuration / 2
		}
		if wait <= 0 {
			wait = time.Second
		}
		if r.reauth {
			renewTimer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				stopTimer(renewTimer)
				return ctx.Err()
			case <-time.After(r.reauthEvery):
				stopTimer(renewTimer)
				if reauthenticated, changed, err := r.reauthenticateIfChanged(ctx); err != nil {
					return err
				} else if changed {
					result = reauthenticated
					continue
				}
				continue
			case <-renewTimer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		resp, err := r.client.TokenRenewSelf(ctx, result.Token, "")
		if err != nil || resp.StatusCode >= 400 {
			reauthenticated, authErr := r.AuthenticateOnce(ctx)
			if authErr != nil {
				return authErr
			}
			result = reauthenticated
			continue
		}
		renewed, err := parseAuthResponse(resp.Body)
		if err != nil {
			return err
		}
		if renewed.Token == "" {
			renewed.Token = result.Token
		}
		result = renewed
	}
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func (r *Runner) reauthLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.reauthEvery):
			_, _, err := r.reauthenticateIfChanged(ctx)
			if err != nil {
				return err
			}
		}
	}
}

func (r *Runner) reauthenticateIfChanged(ctx context.Context) (AuthResult, bool, error) {
	if !r.reauth {
		return AuthResult{}, false, nil
	}
	fingerprint, err := r.method.Fingerprint()
	if err != nil {
		return AuthResult{}, false, err
	}
	r.mu.Lock()
	current := r.current.Fingerprint
	r.mu.Unlock()
	if fingerprint == current {
		return AuthResult{}, false, nil
	}
	result, err := r.AuthenticateOnce(ctx)
	return result, err == nil, err
}

func (r *Runner) addAuthSuccess() {
	if r.metrics != nil {
		r.metrics.AuthSuccess.Add(1)
	}
}

func (r *Runner) addAuthFailure() {
	if r.metrics != nil {
		r.metrics.AuthFailure.Add(1)
	}
}

func NewMethod(method config.AuthMethodConfig) (Method, error) {
	switch method.Type {
	case "approle":
		return &appRoleMethod{options: method.Options}, nil
	case "token_file", "token-file":
		return tokenFileMethod{options: method.Options}, nil
	case "kubernetes":
		return kubernetesMethod{options: method.Options}, nil
	case "jwt":
		return jwtMethod{options: method.Options}, nil
	case "cert", "tls":
		return genericLoginMethod{methodType: "cert", defaultMount: "cert", options: method.Options}, nil
	case "aws":
		return awsMethod{options: method.Options}, nil
	case "azure":
		return azureMethod{options: method.Options}, nil
	case "gcp":
		return gcpMethod{options: method.Options}, nil
	case "ldap":
		return ldapMethod{options: method.Options}, nil
	case "alicloud":
		return validatedGenericMethod("alicloud", "alicloud", method.Options, []string{"role", "region"})
	case "cf", "cloud_foundry":
		return validatedGenericMethod(method.Type, method.Type, method.Options, []string{"role"})
	case "oci":
		return validatedGenericMethod("oci", "oci", method.Options, []string{"type", "role"})
	case "kerberos":
		return validatedGenericMethod("kerberos", "kerberos", method.Options, []string{"username", "service", "realm", "keytab_path", "krb5conf_path"})
	default:
		return nil, fmt.Errorf("unsupported auto-auth method %q", method.Type)
	}
}

type appRoleMethod struct {
	options        map[string]any
	mu             sync.Mutex
	cachedRoleID   string
	cachedSecretID string
}

func (m *appRoleMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	roleID, err := m.roleID()
	if err != nil {
		return AuthResult{}, err
	}
	secretID, err := m.secretID()
	if err != nil {
		return AuthResult{}, err
	}
	payload := map[string]string{"role_id": roleID}
	if secretID != "" {
		payload["secret_id"] = secretID
	}
	resp, err := client.Login(ctx, mountPath(m.options, "approle"), payload)
	if err != nil {
		return AuthResult{}, err
	}
	fingerprint := roleID + ":" + secretID
	removeSecretID := true
	if _, ok := m.options["remove_secret_id_file_after_reading"]; ok {
		removeSecretID = boolOption(m.options, "remove_secret_id_file_after_reading")
	}
	if removeSecretID {
		if path := stringOption(m.options, "secret_id_file_path"); path != "" {
			_ = os.Remove(path)
		}
	}
	return resultFromResponse(resp, func() (string, error) { return fingerprint, nil })
}

func (m *appRoleMethod) Fingerprint() (string, error) {
	roleID, err := m.roleID()
	if err != nil {
		return "", err
	}
	secretID, err := m.secretID()
	if err != nil {
		return "", err
	}
	return roleID + ":" + secretID, nil
}

func (m *appRoleMethod) roleID() (string, error) {
	roleID, err := m.stringOptionOrFileCached("role_id", "role_id_file_path", true, &m.cachedRoleID)
	if err != nil {
		return "", err
	}
	return roleID, nil
}

func (m *appRoleMethod) secretID() (string, error) {
	return m.stringOptionOrFileCached("secret_id", "secret_id_file_path", false, &m.cachedSecretID)
}

func (m *appRoleMethod) stringOptionOrFileCached(valueKey, fileKey string, required bool, cached *string) (string, error) {
	if value := stringOption(m.options, valueKey); value != "" {
		return value, nil
	}
	path := stringOption(m.options, fileKey)
	if path == "" {
		if required {
			return "", fmt.Errorf("%s is required", fileKey)
		}
		return "", nil
	}
	value, err := readFile(path)
	if err != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		if *cached != "" {
			return *cached, nil
		}
		return "", err
	}
	m.mu.Lock()
	*cached = value
	m.mu.Unlock()
	return value, nil
}

type tokenFileMethod struct{ options map[string]any }

func (m tokenFileMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	token, err := readRequiredFile(m.options, "token_file_path")
	if err != nil {
		return AuthResult{}, err
	}
	resp, err := client.TokenLookup(ctx, token)
	if err != nil {
		return AuthResult{}, err
	}
	if resp.StatusCode >= 400 {
		return AuthResult{}, fmt.Errorf("token lookup failed with status %d", resp.StatusCode)
	}
	return AuthResult{Token: token, Fingerprint: token}, nil
}

func (m tokenFileMethod) Fingerprint() (string, error) {
	return readRequiredFile(m.options, "token_file_path")
}

type kubernetesMethod struct{ options map[string]any }

func (m kubernetesMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	path := stringOption(m.options, "token_path")
	if path == "" {
		path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	}
	jwt, err := readFile(path)
	if err != nil {
		return AuthResult{}, err
	}
	payload := map[string]string{"jwt": jwt, "role": stringOption(m.options, "role")}
	resp, err := client.Login(ctx, mountPath(m.options, "kubernetes"), payload)
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m kubernetesMethod) Fingerprint() (string, error) {
	path := stringOption(m.options, "token_path")
	if path == "" {
		path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	}
	return readFile(path)
}

type jwtMethod struct{ options map[string]any }

func (m jwtMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	jwt := stringOption(m.options, "jwt")
	if jwt == "" {
		var err error
		jwt, err = readRequiredFile(m.options, "jwt_path")
		if err != nil {
			return AuthResult{}, err
		}
	}
	payload := map[string]string{"jwt": jwt, "role": stringOption(m.options, "role")}
	resp, err := client.Login(ctx, mountPath(m.options, "jwt"), payload)
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m jwtMethod) Fingerprint() (string, error) {
	if jwt := stringOption(m.options, "jwt"); jwt != "" {
		return jwt, nil
	}
	return readRequiredFile(m.options, "jwt_path")
}

type awsMethod struct{ options map[string]any }

func (m awsMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	payload, err := m.payload(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	resp, err := client.Login(ctx, mountPath(m.options, "aws"), payload)
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m awsMethod) Fingerprint() (string, error) {
	accessKey := firstString(stringOption(m.options, "access_key"), os.Getenv("AWS_ACCESS_KEY_ID"))
	return strings.Join([]string{"aws", stringOption(m.options, "role"), accessKey, stringOption(m.options, "region")}, ":"), nil
}

func (m awsMethod) payload(ctx context.Context) (map[string]any, error) {
	accessKey := firstString(stringOption(m.options, "access_key"), os.Getenv("AWS_ACCESS_KEY_ID"))
	secretKey := firstString(stringOption(m.options, "secret_key"), os.Getenv("AWS_SECRET_ACCESS_KEY"))
	sessionToken := firstString(stringOption(m.options, "session_token"), os.Getenv("AWS_SESSION_TOKEN"))
	if accessKey == "" || secretKey == "" {
		return nil, errors.New("aws auto-auth requires access_key/secret_key or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY")
	}
	region := firstString(stringOption(m.options, "region"), "us-east-1")
	endpoint := firstString(stringOption(m.options, "sts_endpoint"), "https://sts.amazonaws.com/")
	method := http.MethodPost
	body := "Action=GetCallerIdentity&Version=2011-06-15"
	requestURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if fixed := stringOption(m.options, "test_timestamp"); fixed != "" {
		parsed, err := time.Parse("20060102T150405Z", fixed)
		if err != nil {
			return nil, err
		}
		now = parsed
	}
	headers := map[string][]string{
		"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"},
		"Host":         {requestURL.Host},
		"X-Amz-Date":   {now.Format("20060102T150405Z")},
	}
	if sessionToken != "" {
		headers["X-Amz-Security-Token"] = []string{sessionToken}
	}
	if headerValue := stringOption(m.options, "header_value"); headerValue != "" {
		headers["X-Vault-AWS-IAM-Server-ID"] = []string{headerValue}
	}
	headers["Authorization"] = []string{awsAuthorization(method, requestURL, body, headers, accessKey, secretKey, region, now)}
	encodedHeaders, err := json.Marshal(headers)
	if err != nil {
		return nil, err
	}
	_ = ctx
	return map[string]any{
		"role":                    stringOption(m.options, "role"),
		"iam_http_request_method": method,
		"iam_request_url":         base64.StdEncoding.EncodeToString([]byte(requestURL.String())),
		"iam_request_body":        base64.StdEncoding.EncodeToString([]byte(body)),
		"iam_request_headers":     base64.StdEncoding.EncodeToString(encodedHeaders),
	}, nil
}

type azureMethod struct{ options map[string]any }

func (m azureMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	jwt, err := m.jwt(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	payload := map[string]any{"role": stringOption(m.options, "role"), "jwt": jwt}
	for _, key := range []string{"subscription_id", "resource_group_name", "vm_name", "vmss_name"} {
		if value := stringOption(m.options, key); value != "" {
			payload[key] = value
		}
	}
	resp, err := client.Login(ctx, mountPath(m.options, "azure"), payload)
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m azureMethod) Fingerprint() (string, error) {
	return strings.Join([]string{"azure", stringOption(m.options, "role"), stringOption(m.options, "jwt")}, ":"), nil
}

func (m azureMethod) jwt(ctx context.Context) (string, error) {
	if jwt := stringOption(m.options, "jwt"); jwt != "" {
		return jwt, nil
	}
	if path := stringOption(m.options, "jwt_path"); path != "" {
		return readFile(path)
	}
	endpoint := firstString(stringOption(m.options, "metadata_endpoint"), "http://169.254.169.254/metadata/identity/oauth2/token")
	resource := firstString(stringOption(m.options, "resource"), "https://management.azure.com/")
	requestURL, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	query := requestURL.Query()
	if query.Get("api-version") == "" {
		query.Set("api-version", "2018-02-01")
	}
	if query.Get("resource") == "" {
		query.Set("resource", resource)
	}
	requestURL.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata", "true")
	resp, err := metadataHTTPClient().Do(req)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", errors.New("azure metadata returned nil response")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusBadRequest {
		return "", fmt.Errorf("azure metadata returned status %d", resp.StatusCode)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", err
	}
	if body.AccessToken == "" {
		return "", errors.New("azure metadata response missing access_token")
	}
	return body.AccessToken, nil
}

type gcpMethod struct{ options map[string]any }

func (m gcpMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	jwt, err := m.jwt(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	payload := map[string]any{"role": stringOption(m.options, "role"), "jwt": jwt}
	resp, err := client.Login(ctx, mountPath(m.options, "gcp"), payload)
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m gcpMethod) Fingerprint() (string, error) {
	return strings.Join([]string{"gcp", stringOption(m.options, "role"), stringOption(m.options, "jwt")}, ":"), nil
}

func (m gcpMethod) jwt(ctx context.Context) (string, error) {
	if jwt := stringOption(m.options, "jwt"); jwt != "" {
		return jwt, nil
	}
	if path := stringOption(m.options, "jwt_path"); path != "" {
		return readFile(path)
	}
	endpoint := firstString(stringOption(m.options, "metadata_endpoint"), "http://metadata/computeMetadata/v1/instance/service-accounts/default/identity")
	audience := stringOption(m.options, "audience")
	requestURL, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	query := requestURL.Query()
	if audience != "" && query.Get("audience") == "" {
		query.Set("audience", audience)
	}
	if query.Get("format") == "" {
		query.Set("format", "full")
	}
	requestURL.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := metadataHTTPClient().Do(req)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", errors.New("gcp metadata returned nil response")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusBadRequest {
		return "", fmt.Errorf("gcp metadata returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	jwt := strings.TrimSpace(string(body))
	if jwt == "" {
		return "", errors.New("gcp metadata response missing jwt")
	}
	return jwt, nil
}

func firstString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func metadataHTTPClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

func awsAuthorization(method string, requestURL *url.URL, body string, headers map[string][]string, accessKey, secretKey, region string, now time.Time) string {
	signedHeaderNames := make([]string, 0, len(headers))
	for name := range headers {
		signedHeaderNames = append(signedHeaderNames, strings.ToLower(name))
	}
	sort.Strings(signedHeaderNames)
	canonicalHeaders := strings.Builder{}
	for _, name := range signedHeaderNames {
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.Join(headerValues(headers, name), ","))
		canonicalHeaders.WriteByte('\n')
	}
	canonicalURI := requestURL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	payloadHash := sha256Hex([]byte(body))
	canonicalRequest := strings.Join([]string{method, canonicalURI, requestURL.RawQuery, canonicalHeaders.String(), strings.Join(signedHeaderNames, ";"), payloadHash}, "\n")
	date := now.Format("20060102")
	scope := date + "/" + region + "/sts/aws4_request"
	stringToSign := strings.Join([]string{"AWS4-HMAC-SHA256", now.Format("20060102T150405Z"), scope, sha256Hex([]byte(canonicalRequest))}, "\n")
	signingKey := awsSigningKey(secretKey, date, region, "sts")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", accessKey, scope, strings.Join(signedHeaderNames, ";"), signature)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func awsSigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func headerValues(headers map[string][]string, lowerName string) []string {
	for name, values := range headers {
		if strings.ToLower(name) == lowerName {
			return values
		}
	}
	return nil
}

type ldapMethod struct{ options map[string]any }

func (m ldapMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	username := stringOption(m.options, "username")
	if username == "" {
		return AuthResult{}, errors.New("ldap auto-auth requires username")
	}
	password, err := optionalStringOptionOrFile(m.options, "password", "password_file_path")
	if err != nil {
		return AuthResult{}, err
	}
	if password == "" {
		return AuthResult{}, errors.New("ldap auto-auth requires password_file_path or password")
	}
	if boolOptionDefault(m.options, "remove_password_after_reading", true) {
		if path := stringOption(m.options, "password_file_path"); path != "" {
			_ = os.Remove(path)
		}
	}
	mount := strings.Trim(mountPath(m.options, "ldap"), "/") + "/login/" + strings.Trim(username, "/")
	resp, err := client.Login(ctx, mount, map[string]any{"password": password})
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m ldapMethod) Fingerprint() (string, error) {
	password, err := optionalStringOptionOrFile(m.options, "password", "password_file_path")
	if err != nil {
		return "", err
	}
	return "ldap:" + stringOption(m.options, "username") + ":" + password, nil
}

func boolOptionDefault(options map[string]any, key string, fallback bool) bool {
	if _, ok := options[key]; !ok {
		return fallback
	}
	return boolOption(options, key)
}

type genericLoginMethod struct {
	methodType   string
	defaultMount string
	options      map[string]any
}

func validatedGenericMethod(methodType, defaultMount string, options map[string]any, required []string) (Method, error) {
	for _, key := range required {
		if stringOption(options, key) == "" {
			return nil, fmt.Errorf("%s is required for %s auto-auth", key, methodType)
		}
	}
	return genericLoginMethod{methodType: methodType, defaultMount: defaultMount, options: options}, nil
}

func (m genericLoginMethod) Authenticate(ctx context.Context, client Client) (AuthResult, error) {
	payload := map[string]any{}
	for key, value := range m.options {
		if key == "mount_path" || strings.HasSuffix(key, "_file_path") {
			continue
		}
		payload[key] = value
	}
	for key := range m.options {
		if strings.HasSuffix(key, "_file_path") {
			value, err := readFile(fmt.Sprint(m.options[key]))
			if err != nil {
				return AuthResult{}, err
			}
			payload[strings.TrimSuffix(key, "_file_path")] = value
		}
	}
	resp, err := client.Login(ctx, mountPath(m.options, m.defaultMount), payload)
	if err != nil {
		return AuthResult{}, err
	}
	return resultFromResponse(resp, m.Fingerprint)
}

func (m genericLoginMethod) Fingerprint() (string, error) {
	parts := make([]string, 0, len(m.options))
	for key, value := range m.options {
		if strings.HasSuffix(key, "_file_path") {
			contents, err := readFile(fmt.Sprint(value))
			if err != nil {
				return "", err
			}
			parts = append(parts, key+"="+contents)
			continue
		}
		parts = append(parts, key+"="+fmt.Sprint(value))
	}
	return strings.Join(parts, ";"), nil
}

func resultFromResponse(resp *vaultclient.Response, fingerprint func() (string, error)) (AuthResult, error) {
	if resp.StatusCode >= 400 {
		return AuthResult{}, fmt.Errorf("login failed with status %d", resp.StatusCode)
	}
	result, err := parseAuthResponse(resp.Body)
	if err != nil {
		return AuthResult{}, err
	}
	result.Fingerprint, err = fingerprint()
	if err != nil {
		return AuthResult{}, err
	}
	return result, nil
}

func parseAuthResponse(body []byte) (AuthResult, error) {
	var envelope struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			Renewable     bool   `json:"renewable"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return AuthResult{}, err
	}
	return AuthResult{Token: envelope.Auth.ClientToken, Renewable: envelope.Auth.Renewable, LeaseDuration: time.Duration(envelope.Auth.LeaseDuration) * time.Second}, nil
}

func optionalStringOptionOrFile(options map[string]any, valueKey, fileKey string) (string, error) {
	if value := stringOption(options, valueKey); value != "" {
		return value, nil
	}
	path := stringOption(options, fileKey)
	if path == "" {
		return "", nil
	}
	return readFile(path)
}

func readRequiredFile(options map[string]any, key string) (string, error) {
	path := stringOption(options, key)
	if path == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return readFile(path)
}

func readFile(path string) (string, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func mountPath(options map[string]any, fallback string) string {
	if value := stringOption(options, "mount_path"); value != "" {
		return strings.Trim(value, "/")
	}
	return fallback
}

func stringOption(options map[string]any, key string) string {
	if options == nil {
		return ""
	}
	value, ok := options[key]
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func boolOption(options map[string]any, key string) bool {
	value, ok := options[key]
	if !ok {
		return false
	}
	boolValue, ok := value.(bool)
	return ok && boolValue
}

func durationOption(options map[string]any, key string) time.Duration {
	value, ok := options[key]
	if !ok || value == nil {
		return 0
	}
	switch v := value.(type) {
	case string:
		d, _ := time.ParseDuration(v)
		return d
	case int:
		return time.Duration(v)
	case int64:
		return time.Duration(v)
	case float64:
		return time.Duration(v)
	default:
		d, _ := time.ParseDuration(fmt.Sprint(v))
		return d
	}
}

func boolValue(value *bool) bool {
	return value != nil && *value
}
