package autoauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/metrics"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

type fakeClient struct {
	loginMounts    []string
	loginBodies    []any
	loginErrs      []error
	loginResponses [][]byte
	renewCalls     int
	lookups        int
}

func (f *fakeClient) Login(_ context.Context, mountPath string, payload any) (*vaultclient.Response, error) {
	f.loginMounts = append(f.loginMounts, mountPath)
	f.loginBodies = append(f.loginBodies, payload)
	if len(f.loginErrs) > 0 {
		err := f.loginErrs[0]
		f.loginErrs = f.loginErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	body := []byte(`{"auth":{"client_token":"token","renewable":true,"lease_duration":1}}`)
	if len(f.loginResponses) > 0 {
		body = f.loginResponses[0]
		f.loginResponses = f.loginResponses[1:]
	}
	return &vaultclient.Response{StatusCode: 200, Body: body}, nil
}

func (f *fakeClient) TokenLookup(_ context.Context, _ string) (*vaultclient.Response, error) {
	f.lookups++
	return &vaultclient.Response{StatusCode: 200, Body: []byte(`{"data":{"id":"token"}}`)}, nil
}

func (f *fakeClient) TokenRenewSelf(_ context.Context, _ string, _ string) (*vaultclient.Response, error) {
	f.renewCalls++
	return &vaultclient.Response{StatusCode: 500, Body: []byte(`{}`)}, nil
}

type recordingSink struct{ token string }

func (s *recordingSink) WriteToken(_ context.Context, token string) error {
	s.token = token
	return nil
}

func TestAppRoleAuthenticateReadsFilesAndWritesSink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	roleFile := filepath.Join(dir, "role")
	secretFile := filepath.Join(dir, "secret")
	writeAutoAuthFile(t, roleFile, "role-id")
	writeAutoAuthFile(t, secretFile, "secret-id")
	client := &fakeClient{}
	sink := &recordingSink{}
	runner, err := NewRunner(Options{
		Client: client,
		Store:  &TokenStore{},
		Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{
			"role_id_file_path":   roleFile,
			"secret_id_file_path": secretFile,
			"mount_path":          "custom-approle",
		}}}},
		Sinks: []Sink{sink},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.AuthenticateOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Token != "token" || sink.token != "token" || runner.store.Token() != "token" {
		t.Fatalf("token not propagated: %#v sink=%q store=%q", result, sink.token, runner.store.Token())
	}
	if client.loginMounts[0] != "custom-approle" {
		t.Fatalf("mount = %q", client.loginMounts[0])
	}
}

func TestTokenFileMethod(t *testing.T) {
	t.Parallel()

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeAutoAuthFile(t, tokenFile, "file-token")
	runner, err := NewRunner(Options{
		Client: &fakeClient{},
		Store:  &TokenStore{},
		Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "token_file", Options: map[string]any{"token_file_path": tokenFile}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.AuthenticateOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Token != "file-token" {
		t.Fatalf("token = %q", result.Token)
	}
}

func TestKubernetesJWTAndGenericMethods(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	jwtPath := filepath.Join(dir, "jwt")
	writeAutoAuthFile(t, jwtPath, "jwt-token")
	methods := []config.AuthMethodConfig{
		{Type: "kubernetes", Options: map[string]any{"token_path": jwtPath, "role": "app"}},
		{Type: "jwt", Options: map[string]any{"jwt_path": jwtPath, "role": "app"}},
		{Type: "cert", Options: map[string]any{"name": "web"}},
	}
	for _, method := range methods {
		t.Run(method.Type, func(t *testing.T) {
			t.Parallel()
			client := &fakeClient{}
			runner, err := NewRunner(Options{Client: client, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{method}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(client.loginMounts) != 1 {
				t.Fatalf("login mounts = %#v", client.loginMounts)
			}
		})
	}
}

func TestAWSIAMMethodBuildsSignedPayload(t *testing.T) {
	t.Parallel()

	client := &fakeClient{}
	runner, err := NewRunner(Options{Client: client, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "aws", Options: map[string]any{"role": "aws-role", "access_key": "AKID", "secret_key": "SECRET", "session_token": "SESSION", "region": "us-east-1", "test_timestamp": "20260702T120000Z"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	payload := client.loginBodies[0].(map[string]any)
	if payload["role"] != "aws-role" || payload["iam_http_request_method"] != http.MethodPost {
		t.Fatalf("payload = %#v", payload)
	}
	headersJSON, err := base64.StdEncoding.DecodeString(payload["iam_request_headers"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var headers map[string][]string
	if err := json.Unmarshal(headersJSON, &headers); err != nil {
		t.Fatal(err)
	}
	authHeaders := headers["Authorization"]
	tokenHeaders := headers["X-Amz-Security-Token"]
	if len(authHeaders) == 0 || authHeaders[0] == "" || len(tokenHeaders) == 0 || tokenHeaders[0] != "SESSION" {
		t.Fatalf("headers = %#v", headers)
	}
}

func TestAzureAndGCPMethodsUseMetadataEndpoints(t *testing.T) {
	t.Parallel()

	azureServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			t.Fatalf("azure metadata header = %q", r.Header.Get("Metadata"))
		}
		_, _ = w.Write([]byte(`{"access_token":"azure-jwt"}`))
	}))
	t.Cleanup(azureServer.Close)
	gcpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Fatalf("gcp metadata header = %q", r.Header.Get("Metadata-Flavor"))
		}
		_, _ = w.Write([]byte("gcp-jwt"))
	}))
	t.Cleanup(gcpServer.Close)

	for _, tc := range []config.AuthMethodConfig{
		{Type: "azure", Options: map[string]any{"role": "azure-role", "metadata_endpoint": azureServer.URL}},
		{Type: "gcp", Options: map[string]any{"role": "gcp-role", "metadata_endpoint": gcpServer.URL, "audience": "vault"}},
	} {
		client := &fakeClient{}
		runner, err := NewRunner(Options{Client: client, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{tc}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		payload := client.loginBodies[0].(map[string]any)
		if payload["jwt"] == "" || payload["role"] == "" {
			t.Fatalf("payload = %#v", payload)
		}
	}
}

func TestCloudMethodMissingCredentialsErrors(t *testing.T) {
	t.Parallel()

	runner, err := NewRunner(Options{Client: &fakeClient{}, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "aws", Options: map[string]any{"role": "aws-role"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "AWS_ACCESS_KEY_ID") {
		t.Fatalf("err = %v", err)
	}
}

func TestLDAPMethodReadsPasswordAndUsesUsernamePath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	passwordPath := filepath.Join(dir, "password")
	writeAutoAuthFile(t, passwordPath, "secret")
	remove := false
	client := &fakeClient{}
	runner, err := NewRunner(Options{Client: client, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "ldap", Options: map[string]any{"username": "alice", "password_file_path": passwordPath, "remove_password_after_reading": remove}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.loginMounts[0] != "ldap/login/alice" {
		t.Fatalf("mount = %q", client.loginMounts[0])
	}
	payload := client.loginBodies[0].(map[string]any)
	if payload["password"] != "secret" {
		t.Fatalf("payload = %#v", payload)
	}
}

func TestPlatformMethodsValidateRequiredFields(t *testing.T) {
	t.Parallel()

	valid := []config.AuthMethodConfig{
		{Type: "alicloud", Options: map[string]any{"role": "r", "region": "us-east-1"}},
		{Type: "cf", Options: map[string]any{"role": "r"}},
		{Type: "oci", Options: map[string]any{"type": "apikey", "role": "r"}},
		{Type: "kerberos", Options: map[string]any{"username": "u", "service": "s", "realm": "r", "keytab_path": "k", "krb5conf_path": "c"}},
	}
	for _, method := range valid {
		if _, err := NewMethod(method); err != nil {
			t.Fatalf("%s err = %v", method.Type, err)
		}
	}
	if _, err := NewMethod(config.AuthMethodConfig{Type: "oci", Options: map[string]any{"role": "r"}}); err == nil || !strings.Contains(err.Error(), "type") {
		t.Fatalf("err = %v", err)
	}
}

func TestGenericPlatformMethodPayloadAndFingerprint(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	writeAutoAuthFile(t, secretPath, "from-file")
	client := &fakeClient{}
	runner, err := NewRunner(Options{Client: client, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "oci", Options: map[string]any{"type": "apikey", "role": "r", "secret_file_path": secretPath, "mount_path": "oci-custom"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.loginMounts[0] != "oci-custom" {
		t.Fatalf("mount = %q", client.loginMounts[0])
	}
	payload := client.loginBodies[0].(map[string]any)
	if payload["secret"] != "from-file" || payload["mount_path"] != nil {
		t.Fatalf("payload = %#v", payload)
	}
	method, err := NewMethod(config.AuthMethodConfig{Type: "oci", Options: map[string]any{"type": "apikey", "role": "r", "secret_file_path": secretPath}})
	if err != nil {
		t.Fatal(err)
	}
	fp, err := method.Fingerprint()
	if err != nil || !strings.Contains(fp, "secret_file_path=from-file") {
		t.Fatalf("fp=%q err=%v", fp, err)
	}
}

func TestAuthErrorBranchesAndDurationOptions(t *testing.T) {
	t.Parallel()

	client := &fakeClient{loginResponses: [][]byte{[]byte(`{"auth":{}}`)}}
	runner, err := NewRunner(Options{Client: client, Store: &TokenStore{}, Config: &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id": "s", "min_backoff": "2s", "max_backoff": "3s"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if runner.backoffMin != 2*time.Second || runner.backoffMax != 3*time.Second {
		t.Fatalf("backoff min=%s max=%s", runner.backoffMin, runner.backoffMax)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "did not include token") {
		t.Fatalf("err = %v", err)
	}
	if durationOption(map[string]any{"d": int64(time.Second)}, "d") != time.Second {
		t.Fatal("int64 duration not parsed")
	}
	if durationOption(map[string]any{"d": float64(time.Second)}, "d") != time.Second {
		t.Fatal("float duration not parsed")
	}
}

func TestRunRetriesAndRenews(t *testing.T) {
	t.Parallel()

	client := &fakeClient{
		loginErrs: []error{errors.New("boom"), nil, nil},
		loginResponses: [][]byte{
			[]byte(`{"auth":{"client_token":"token","renewable":true,"lease_duration":1}}`),
			[]byte(`{"auth":{"client_token":"token","renewable":false,"lease_duration":0}}`),
		},
	}
	runner, err := NewRunner(Options{
		Client:      client,
		Store:       &TokenStore{},
		Config:      &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id": "s"}}}},
		BackoffMin:  time.Millisecond,
		BackoffMax:  time.Millisecond,
		RenewBefore: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(client.loginMounts) != 3 || client.renewCalls != 1 {
		t.Fatalf("login=%d renew=%d", len(client.loginMounts), client.renewCalls)
	}
}

func TestRunReauthenticatesOnCredentialChange(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	writeAutoAuthFile(t, secretFile, "one")
	reauth := true
	client := &fakeClient{loginResponses: [][]byte{
		[]byte(`{"auth":{"client_token":"one","renewable":false,"lease_duration":0}}`),
		[]byte(`{"auth":{"client_token":"two","renewable":false,"lease_duration":0}}`),
	}}
	runner, err := NewRunner(Options{
		Client:      client,
		Store:       &TokenStore{},
		Config:      &config.AutoAuthConfig{EnableReauthOnNewCredentials: &reauth, Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id_file_path": secretFile}}}},
		ReauthEvery: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	deadline := time.After(time.Second)
	for runner.store.Token() != "one" {
		select {
		case err := <-done:
			t.Fatalf("run stopped early: %v", err)
		case <-deadline:
			t.Fatal("initial auth did not complete")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	writeAutoAuthFile(t, secretFile, "two")
	deadline = time.After(time.Second)
	for runner.store.Token() != "two" {
		select {
		case err := <-done:
			t.Fatalf("run stopped early: %v", err)
		case <-deadline:
			t.Fatal("reauth did not update token")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("run err = %v", err)
	}
}

func TestAuthMetrics(t *testing.T) {
	t.Parallel()

	counters := &metrics.Counters{}
	runner, err := NewRunner(Options{
		Client:  &fakeClient{loginErrs: []error{errors.New("boom"), nil}},
		Store:   &TokenStore{},
		Config:  &config.AutoAuthConfig{Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id": "s"}}}},
		Metrics: counters,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err == nil {
		t.Fatal("expected auth error")
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if counters.AuthFailure.Load() != 1 || counters.AuthSuccess.Load() != 1 {
		t.Fatalf("metrics = %#v", counters.Snapshot())
	}
}

func TestRunRenewablePollsCredentialChangesUntilCanceled(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	writeAutoAuthFile(t, secretFile, "secret")
	reauth := true
	runner, err := NewRunner(Options{
		Client:      &fakeClient{},
		Store:       &TokenStore{},
		Config:      &config.AutoAuthConfig{EnableReauthOnNewCredentials: &reauth, Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id_file_path": secretFile}}}},
		ReauthEvery: time.Millisecond,
		RenewBefore: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := runner.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("run err = %v", err)
	}
}

func TestReauthenticateOnCredentialChange(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	writeAutoAuthFile(t, secretFile, "one")
	reauth := true
	client := &fakeClient{}
	runner, err := NewRunner(Options{
		Client: client,
		Store:  &TokenStore{},
		Config: &config.AutoAuthConfig{
			EnableReauthOnNewCredentials: &reauth,
			Methods:                      []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id_file_path": secretFile}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.AuthenticateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	changed, err := runner.ReauthenticateIfCredentialsChanged(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("unexpected reauth without credential change")
	}
	writeAutoAuthFile(t, secretFile, "two")
	changed, err = runner.ReauthenticateIfCredentialsChanged(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !changed || len(client.loginMounts) != 2 {
		t.Fatalf("changed=%v logins=%d", changed, len(client.loginMounts))
	}
}

func TestExitOnErrStopsRetry(t *testing.T) {
	t.Parallel()

	exitOnErr := true
	runner, err := NewRunner(Options{
		Client:     &fakeClient{loginErrs: []error{errors.New("boom")}},
		Store:      &TokenStore{},
		Config:     &config.AutoAuthConfig{ExitOnErr: &exitOnErr, Methods: []config.AuthMethodConfig{{Type: "approle", Options: map[string]any{"role_id": "r", "secret_id": "s"}}}},
		BackoffMin: time.Millisecond,
		BackoffMax: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(context.Background()); err == nil {
		t.Fatal("expected auth error")
	}
}

func TestFingerprintsAndErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	writeAutoAuthFile(t, file, "tok")
	tokenMethod, err := NewMethod(config.AuthMethodConfig{Type: "token_file", Options: map[string]any{"token_file_path": file}})
	if err != nil {
		t.Fatal(err)
	}
	if fp, err := tokenMethod.Fingerprint(); err != nil || fp != "tok" {
		t.Fatalf("token fp=%q err=%v", fp, err)
	}
	ldap, err := NewMethod(config.AuthMethodConfig{Type: "ldap", Options: map[string]any{"password_file_path": file, "username": "u"}})
	if err != nil {
		t.Fatal(err)
	}
	if fp, err := ldap.Fingerprint(); err != nil || fp != "ldap:u:tok" {
		t.Fatalf("ldap fp=%q err=%v", fp, err)
	}
	if _, err := NewMethod(config.AuthMethodConfig{Type: "bogus"}); err == nil {
		t.Fatal("expected unsupported method")
	}
	if _, err := NewRunner(Options{Client: &fakeClient{}, Config: &config.AutoAuthConfig{}}); err == nil {
		t.Fatal("expected missing method")
	}
}

func writeAutoAuthFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
