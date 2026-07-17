package vaultclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
)

type Client struct {
	baseURL    *url.URL
	namespace  string
	httpClient *http.Client
	maxRetries int
	retryWait  time.Duration
}

func (c *Client) KVEvents(ctx context.Context, token string) (io.ReadCloser, error) {
	if c == nil {
		return nil, fmt.Errorf("nil vault client")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.resolveURL("/v1/sys/events/subscribe/kv*", ""), nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("kv event subscription returned nil response")
	}
	if resp.StatusCode >= http.StatusBadRequest {
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		return nil, fmt.Errorf("kv event subscription failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

type Option struct {
	Address            string
	Namespace          string
	CACert             string
	CAPath             string
	ClientCert         string
	ClientKey          string
	TLSSkipVerify      bool
	TLSServerName      string
	MaxRetries         int
	MaxIdleConnections int
	DisableKeepAlives  bool
	RetryWaitMin       time.Duration
	RetryWaitMax       time.Duration
}

type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

func New(option Option) (*Client, error) {
	if strings.TrimSpace(option.Address) == "" {
		return nil, fmt.Errorf("vault address is required")
	}
	baseURL, err := url.Parse(option.Address)
	if err != nil {
		return nil, fmt.Errorf("parse vault address: %w", err)
	}
	if baseURL.Scheme != "http" && baseURL.Scheme != "https" {
		return nil, fmt.Errorf("vault address scheme must be http or https")
	}
	if baseURL.Host == "" {
		return nil, fmt.Errorf("vault address host is required")
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          option.MaxIdleConnections,
		MaxIdleConnsPerHost:   option.MaxIdleConnections,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     option.DisableKeepAlives,
	}
	if baseURL.Scheme == "https" || option.CACert != "" || option.ClientCert != "" || option.TLSSkipVerify || option.TLSServerName != "" {
		tlsConfig, err := buildTLSConfig(option)
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = tlsConfig
	}

	retryWait := option.RetryWaitMin
	if retryWait <= 0 {
		retryWait = 100 * time.Millisecond
	}
	maxRetries := option.MaxRetries
	switch maxRetries {
	case 0:
		maxRetries = 12
	case -1:
		maxRetries = 0
	}
	return &Client{
		baseURL:    baseURL,
		namespace:  strings.Trim(option.Namespace, "/"),
		httpClient: &http.Client{Transport: transport},
		maxRetries: maxRetries,
		retryWait:  retryWait,
	}, nil
}

func NewFromConfig(vault *config.VaultConfig) (*Client, error) {
	if vault == nil {
		return nil, fmt.Errorf("vault config is required")
	}
	var option Option
	assignString(&option.Address, vault.Address)
	assignString(&option.Namespace, vault.Namespace)
	assignString(&option.CACert, vault.CACert)
	assignString(&option.CAPath, vault.CAPath)
	assignString(&option.ClientCert, vault.ClientCert)
	assignString(&option.ClientKey, vault.ClientKey)
	assignString(&option.TLSServerName, vault.TLSServerName)
	assignBool(&option.TLSSkipVerify, vault.TLSSkipVerify)
	assignBool(&option.DisableKeepAlives, vault.DisableKeepAlives)
	assignInt(&option.MaxRetries, vault.MaxRetries)
	assignInt(&option.MaxIdleConnections, vault.MaxIdleConnections)
	assignDuration(&option.RetryWaitMin, vault.RetryWaitMin)
	assignDuration(&option.RetryWaitMax, vault.RetryWaitMax)
	return New(option)
}

func (c *Client) Forward(ctx context.Context, method, requestPath, rawQuery string, header http.Header, body []byte) (*Response, error) {
	return c.do(ctx, method, requestPath, rawQuery, header, body)
}

func (c *Client) Health(ctx context.Context) (*Response, error) {
	return c.do(ctx, http.MethodGet, "/v1/sys/health", "", nil, nil)
}

func (c *Client) Version(ctx context.Context) (*Response, error) {
	return c.do(ctx, http.MethodGet, "/v1/sys/seal-status", "", nil, nil)
}

func (c *Client) Login(ctx context.Context, mountPath string, payload any) (*Response, error) {
	if strings.Contains(strings.Trim(mountPath, "/"), "/login/") {
		return c.jsonRequest(ctx, http.MethodPost, path.Join("/v1/auth", mountPath), payload, "")
	}
	return c.jsonRequest(ctx, http.MethodPost, path.Join("/v1/auth", mountPath, "login"), payload, "")
}

func (c *Client) TokenLookup(ctx context.Context, token string) (*Response, error) {
	return c.jsonRequestWithToken(ctx, http.MethodGet, "/v1/auth/token/lookup-self", nil, token)
}

func (c *Client) TokenRenewSelf(ctx context.Context, token string, increment string) (*Response, error) {
	payload := map[string]string{}
	if increment != "" {
		payload["increment"] = increment
	}
	return c.jsonRequestWithToken(ctx, http.MethodPost, "/v1/auth/token/renew-self", payload, token)
}

func (c *Client) LeaseRenew(ctx context.Context, token, leaseID, increment string) (*Response, error) {
	payload := map[string]string{"lease_id": leaseID}
	if increment != "" {
		payload["increment"] = increment
	}
	return c.jsonRequestWithToken(ctx, http.MethodPut, "/v1/sys/leases/renew", payload, token)
}

func (c *Client) CapabilitiesSelf(ctx context.Context, token, namespace string, paths []string) (*Response, error) {
	headers := http.Header{"Content-Type": []string{"application/json"}}
	if token != "" {
		headers.Set("X-Vault-Token", token)
	}
	if namespace != "" {
		headers.Set("X-Vault-Namespace", namespace)
	}
	return c.jsonRequestWithHeaders(ctx, http.MethodPost, "/v1/sys/capabilities-self", map[string][]string{"paths": paths}, headers)
}

func (c *Client) Mounts(ctx context.Context, token, namespace string) (*Response, error) {
	headers := http.Header{"Content-Type": []string{"application/json"}}
	if token != "" {
		headers.Set("X-Vault-Token", token)
	}
	if namespace != "" {
		headers.Set("X-Vault-Namespace", namespace)
	}
	return c.jsonRequestWithHeaders(ctx, http.MethodGet, "/v1/sys/internal/ui/mounts", nil, headers)
}

func (c *Client) Wrap(ctx context.Context, token string, payload any, ttl string) (*Response, error) {
	headers := http.Header{}
	if ttl != "" {
		headers.Set("X-Vault-Wrap-TTL", ttl)
	}
	if token != "" {
		headers.Set("X-Vault-Token", token)
	}
	return c.jsonRequestWithHeaders(ctx, http.MethodPost, "/v1/sys/wrapping/wrap", payload, headers)
}

func (c *Client) Unwrap(ctx context.Context, wrappingToken string) (*Response, error) {
	return c.jsonRequestWithToken(ctx, http.MethodPost, "/v1/sys/wrapping/unwrap", nil, wrappingToken)
}

func (c *Client) Revoke(ctx context.Context, token, requestPath string, payload any) (*Response, error) {
	return c.jsonRequestWithToken(ctx, http.MethodPost, requestPath, payload, token)
}

func (c *Client) jsonRequest(ctx context.Context, method, requestPath string, payload any, token string) (*Response, error) {
	return c.jsonRequestWithToken(ctx, method, requestPath, payload, token)
}

func (c *Client) jsonRequestWithToken(ctx context.Context, method, requestPath string, payload any, token string) (*Response, error) {
	headers := http.Header{"Content-Type": []string{"application/json"}}
	if token != "" {
		headers.Set("X-Vault-Token", token)
	}
	return c.jsonRequestWithHeaders(ctx, method, requestPath, payload, headers)
}

func (c *Client) jsonRequestWithHeaders(ctx context.Context, method, requestPath string, payload any, headers http.Header) (*Response, error) {
	body, err := encodeJSON(payload)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, method, requestPath, "", headers, body)
}

func (c *Client) do(ctx context.Context, method, requestPath, rawQuery string, header http.Header, body []byte) (*Response, error) {
	if c == nil {
		return nil, fmt.Errorf("nil vault client")
	}
	requestURL := c.resolveURL(requestPath, rawQuery)
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return nil, context.Canceled
			case <-time.After(c.retryWait):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, requestURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		copyForwardHeaders(req.Header, header)
		if c.namespace != "" && req.Header.Get("X-Vault-Namespace") == "" {
			req.Header.Set("X-Vault-Namespace", c.namespace)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil {
			lastErr = fmt.Errorf("vault returned nil response")
			continue
		}
		respBody, readErr := io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		response := &Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Body: respBody}
		if resp.StatusCode >= 500 && attempt < c.maxRetries {
			lastErr = fmt.Errorf("vault returned %s", resp.Status)
			continue
		}
		return response, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("vault request failed without response")
	}
	return nil, lastErr
}

func (c *Client) resolveURL(requestPath, rawQuery string) string {
	clone := *c.baseURL
	basePath := strings.TrimRight(clone.Path, "/")
	clone.Path = basePath + "/" + strings.TrimLeft(requestPath, "/")
	clone.RawQuery = rawQuery
	return clone.String()
}

func buildTLSConfig(option Option) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: option.TLSSkipVerify, // #nosec G402 - explicit Vault-compatible user option.
		ServerName:         option.TLSServerName,
	}
	if option.CACert != "" || option.CAPath != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if option.CAPath != "" {
			if err := appendCAPEMDir(pool, option.CAPath); err != nil {
				return nil, err
			}
		}
		if option.CACert != "" {
			pemBytes, err := os.ReadFile(option.CACert)
			if err != nil {
				return nil, fmt.Errorf("read vault CA certificate: %w", err)
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("parse vault CA certificate %q", option.CACert)
			}
		}
		tlsConfig.RootCAs = pool
	}
	if option.ClientCert != "" || option.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(option.ClientCert, option.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load vault client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	return tlsConfig, nil
}

func appendCAPEMDir(pool *x509.CertPool, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read vault CA path: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".pem" && ext != ".crt" && ext != ".cer" {
			continue
		}
		pemBytes, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("read vault CA path file %q: %w", name, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("parse vault CA path file %q", name)
		}
	}
	return nil
}

func copyForwardHeaders(dst, src http.Header) {
	for name, values := range src {
		canonical := http.CanonicalHeaderKey(name)
		if !forwardHeader(canonical) {
			continue
		}
		for _, value := range values {
			dst.Add(canonical, value)
		}
	}
}

func forwardHeader(name string) bool {
	switch name {
	case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return false
	default:
		return true
	}
}

func encodeJSON(payload any) ([]byte, error) {
	if payload == nil {
		return nil, nil
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode JSON payload: %w", err)
	}
	return body, nil
}

func assignString(target *string, source *string) {
	if source != nil {
		*target = *source
	}
}

func assignBool(target *bool, source *bool) {
	if source != nil {
		*target = *source
	}
}

func assignInt(target *int, source *int) {
	if source != nil {
		*target = *source
	}
}

func assignDuration(target *time.Duration, source *time.Duration) {
	if source != nil {
		*target = *source
	}
}
