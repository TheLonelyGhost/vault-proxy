package vaultclient

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
)

func TestForwardPreservesRequestPartsAndNamespace(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Path != "/v1/secret/data/app" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if r.URL.RawQuery != "version=1" {
			t.Fatalf("query = %s", r.URL.RawQuery)
		}
		if got := r.Header.Get("X-Vault-Token"); got != "client-token" {
			t.Fatalf("token header = %q", got)
		}
		if got := r.Header.Get("X-Vault-Namespace"); got != "admin" {
			t.Fatalf("namespace header = %q", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != `{"hello":"world"}` {
			t.Fatalf("body = %s", body)
		}
		w.Header().Set("X-Test", "ok")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(server.Close)

	client, err := New(Option{Address: server.URL, Namespace: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Forward(context.Background(), http.MethodPut, "/v1/secret/data/app", "version=1", http.Header{"X-Vault-Token": []string{"client-token"}}, []byte(`{"hello":"world"}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Test"); got != "ok" {
		t.Fatalf("response header = %q", got)
	}
	if string(resp.Body) != `{"ok":true}` {
		t.Fatalf("response body = %s", resp.Body)
	}
}

func TestKVEventsSubscribesWithTokenAndNamespace(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/events/subscribe/kv*" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("X-Vault-Token"); got != "tok" {
			t.Fatalf("token = %q", got)
		}
		if got := r.Header.Get("X-Vault-Namespace"); got != "admin" {
			t.Fatalf("namespace = %q", got)
		}
		_, _ = w.Write([]byte("data: {}\n"))
	}))
	t.Cleanup(server.Close)
	client, err := New(Option{Address: server.URL, Namespace: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := client.KVEvents(context.Background(), "tok")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "data: {}\n" {
		t.Fatalf("body = %q", data)
	}
}

func TestKVEventsStatusError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	client, err := New(Option{Address: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.KVEvents(context.Background(), "tok"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoginSupportsUserSpecificLoginPath(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/ldap/login/alice" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"tok"}}`))
	}))
	t.Cleanup(server.Close)
	client, err := New(Option{Address: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(context.Background(), "ldap/login/alice", map[string]string{"password": "secret"}); err != nil {
		t.Fatal(err)
	}
}

func TestRetriesServerErrors(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "try again", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)

	client, err := New(Option{Address: server.URL, MaxRetries: 1, RetryWaitMin: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d", got)
	}
	if string(resp.Body) != "ok" {
		t.Fatalf("body = %s", resp.Body)
	}
}

func TestHelperCalls(t *testing.T) {
	t.Parallel()

	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" token="+r.Header.Get("X-Vault-Token"))
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(server.Close)

	client, err := New(Option{Address: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	checks := []func() (*Response, error){
		func() (*Response, error) { return client.Version(ctx) },
		func() (*Response, error) { return client.Login(ctx, "approle", map[string]string{"role_id": "r"}) },
		func() (*Response, error) { return client.TokenLookup(ctx, "tok") },
		func() (*Response, error) { return client.TokenRenewSelf(ctx, "tok", "1m") },
		func() (*Response, error) { return client.LeaseRenew(ctx, "tok", "lease", "1m") },
		func() (*Response, error) {
			return client.CapabilitiesSelf(ctx, "tok", "admin", []string{"secret/data/app"})
		},
		func() (*Response, error) { return client.Mounts(ctx, "tok", "admin") },
		func() (*Response, error) { return client.Wrap(ctx, "tok", map[string]string{"a": "b"}, "5m") },
		func() (*Response, error) { return client.Unwrap(ctx, "wrap") },
		func() (*Response, error) {
			return client.Revoke(ctx, "tok", "/v1/sys/leases/revoke", map[string]string{"lease_id": "lease"})
		},
	}
	for _, check := range checks {
		if _, err := check(); err != nil {
			t.Fatal(err)
		}
	}

	want := []string{
		"GET /v1/sys/seal-status token=",
		"POST /v1/auth/approle/login token=",
		"GET /v1/auth/token/lookup-self token=tok",
		"POST /v1/auth/token/renew-self token=tok",
		"PUT /v1/sys/leases/renew token=tok",
		"POST /v1/sys/capabilities-self token=tok",
		"GET /v1/sys/internal/ui/mounts token=tok",
		"POST /v1/sys/wrapping/wrap token=tok",
		"POST /v1/sys/wrapping/unwrap token=wrap",
		"POST /v1/sys/leases/revoke token=tok",
	}
	if strings.Join(seen, "\n") != strings.Join(want, "\n") {
		t.Fatalf("seen:\n%s", strings.Join(seen, "\n"))
	}
}

func TestTLSCAAndServerName(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM := selfSignedCert(t, "vault.test")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := New(Option{Address: server.URL, CACert: caFile, TLSServerName: "vault.test"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "ok" {
		t.Fatalf("body = %s", resp.Body)
	}
}

func TestTLSCAPath(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM := selfSignedCert(t, "vault.test")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "vault.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := New(Option{Address: server.URL, CAPath: dir, TLSServerName: "vault.test"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "ok" {
		t.Fatalf("body = %s", resp.Body)
	}
}

func TestTLSCAPathErrors(t *testing.T) {
	t.Parallel()

	if _, err := New(Option{Address: "https://vault.example.com", CAPath: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("expected missing CA path error")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.pem"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Option{Address: "https://vault.example.com", CAPath: dir}); err == nil {
		t.Fatal("expected invalid CA path file error")
	}
}

func TestTLSClientCertErrors(t *testing.T) {
	t.Parallel()

	if _, err := New(Option{Address: "https://vault.example.com", ClientCert: "missing.crt", ClientKey: "missing.key"}); err == nil {
		t.Fatal("expected missing client certificate error")
	}
}

func TestInvalidAddress(t *testing.T) {
	t.Parallel()

	if _, err := New(Option{Address: "ftp://vault.example.com"}); err == nil {
		t.Fatal("expected invalid scheme error")
	}
}

func TestNewFromConfigAssignsFields(t *testing.T) {
	t.Parallel()

	address := "http://127.0.0.1:8200"
	namespace := "admin"
	skipVerify := true
	maxRetries := 2
	maxIdle := 4
	disableKeepAlives := true
	retryMin := time.Millisecond
	client, err := NewFromConfig(&config.VaultConfig{Address: &address, Namespace: &namespace, TLSSkipVerify: &skipVerify, MaxRetries: &maxRetries, MaxIdleConnections: &maxIdle, DisableKeepAlives: &disableKeepAlives, RetryWaitMin: &retryMin})
	if err != nil {
		t.Fatal(err)
	}
	if client.namespace != "admin" || client.maxRetries != 2 || client.retryWait != time.Millisecond {
		t.Fatalf("client = %#v", client)
	}
}

func TestForwardHeaderFiltersHopByHop(t *testing.T) {
	t.Parallel()

	dst := http.Header{}
	copyForwardHeaders(dst, http.Header{"Connection": []string{"close"}, "X-Test": []string{"ok"}})
	if dst.Get("Connection") != "" || dst.Get("X-Test") != "ok" {
		t.Fatalf("headers = %#v", dst)
	}
}

func selfSignedCert(t *testing.T, dnsName string) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{dnsName},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}
