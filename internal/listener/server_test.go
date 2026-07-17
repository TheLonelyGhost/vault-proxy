package listener

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
)

func TestTCPListenerStarts(t *testing.T) {
	t.Parallel()

	tlsDisable := true
	addr := "127.0.0.1:0"
	server := New(config.ListenerConfig{Type: "tcp", Address: &addr, TLSDisable: &tlsDisable}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Shutdown(context.Background()) })

	resp, err := http.Get("http://" + server.Address())
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %s", body)
	}
}

func TestUnixListenerStartsAndCleansSocket(t *testing.T) {
	t.Parallel()

	dir, err := os.MkdirTemp("/tmp", "vault-proxy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "proxy.sock")
	server := New(config.ListenerConfig{Type: "unix", SocketPath: &socket}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}
	resp, err := client.Get("http://unix/")
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %s", body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists or stat failed: %v", err)
	}
}

func TestReloadTLSRequiresCertPair(t *testing.T) {
	t.Parallel()

	certFile := "cert.pem"
	server := New(config.ListenerConfig{Type: "tcp", TLSCertFile: &certFile}, nil)
	if err := server.ReloadTLS(); err == nil {
		t.Fatal("expected missing key error")
	}
}

func TestGetCertificateErrorsWhenMissing(t *testing.T) {
	t.Parallel()

	server := New(config.ListenerConfig{Type: "tcp"}, nil)
	if _, err := server.getCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("expected missing certificate")
	}
}

func TestUnsupportedListenerType(t *testing.T) {
	t.Parallel()

	server := New(config.ListenerConfig{Type: "bad"}, nil)
	if err := server.Start(); err == nil {
		t.Fatal("expected unsupported listener")
	}
}

func TestServeErrorHandler(t *testing.T) {
	t.Parallel()

	want := errors.New("serve failed")
	var got error
	server := New(config.ListenerConfig{Type: "tcp"}, nil).SetErrorHandler(func(err error) { got = err })
	server.handleServeError(http.ErrServerClosed)
	if got != nil {
		t.Fatalf("shutdown error reported: %v", got)
	}
	server.handleServeError(want)
	if !errors.Is(got, want) {
		t.Fatalf("reported error = %v", got)
	}
}

func TestTCPDefaultAddress(t *testing.T) {
	t.Parallel()

	server := New(config.ListenerConfig{Type: "tcp"}, nil)
	if got := server.Address(); got != "127.0.0.1:8200" {
		t.Fatalf("address = %q", got)
	}
}

func TestListenerLimitsAndCustomHeaders(t *testing.T) {
	t.Parallel()

	tlsDisable := true
	addr := "127.0.0.1:0"
	maxToken := int64(3)
	maxRequest := int64(4)
	headers := map[string]map[string][]string{"default": {"X-Test": {"default"}}, "431": {"X-Test": {"too-large"}}}
	server := New(config.ListenerConfig{Type: "tcp", Address: &addr, TLSDisable: &tlsDisable, MaxTokenHeaderSize: &maxToken, MaxRequestSize: &maxRequest, CustomResponseHeaders: headers}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Shutdown(context.Background()) })
	req, err := http.NewRequest(http.MethodGet, "http://"+server.Address(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", "long")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge || resp.Header.Get("X-Test") != "too-large" {
		t.Fatalf("status=%d header=%q", resp.StatusCode, resp.Header.Get("X-Test"))
	}
}

func TestTLSConfigOptions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir)
	minVersion := "tls12"
	maxVersion := "tls13"
	cipherSuites := "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	requireClient := true
	server := New(config.ListenerConfig{Type: "tcp", TLSCertFile: &certFile, TLSKeyFile: &keyFile, TLSMinVersion: &minVersion, TLSMaxVersion: &maxVersion, TLSCipherSuites: &cipherSuites, TLSClientCAFile: &certFile, TLSRequireClientCert: &requireClient}, nil)
	if err := server.ReloadTLS(); err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := server.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS12 || tlsConfig.MaxVersion != tls.VersionTLS13 || tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || len(tlsConfig.CipherSuites) != 1 || tlsConfig.ClientCAs == nil {
		t.Fatalf("tls config = %#v", tlsConfig)
	}
}

func writeSelfSignedCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
