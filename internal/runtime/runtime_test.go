package runtime

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelonelyghost/vault-proxy/internal/config"
	"github.com/thelonelyghost/vault-proxy/internal/vaultclient"
)

func TestRunRequiresConfig(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	if code := Run(context.Background(), nil, &bytes.Buffer{}, &stderr); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(stderr.String(), "config") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunConfigAndStartPaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.hcl")
	writeRuntimeFile(t, bad, `vault { address = "" }`)
	if code := Run(context.Background(), []string{"-config", bad}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("bad config code = %d", code)
	}

	startBad := filepath.Join(dir, "start-bad.hcl")
	writeRuntimeFile(t, startBad, `
vault { address = "http://127.0.0.1:8200" }
listener "tcp" {
  address = "bad-address"
  tls_disable = true
}
`)
	if code := Run(context.Background(), []string{"-config", startBad}, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("start error code = %d", code)
	}

	ok := filepath.Join(dir, "ok.hcl")
	writeRuntimeFile(t, ok, `vault { address = "http://127.0.0.1:8200" }`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(ctx, []string{"-config", ok}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("success code = %d", code)
	}
}

func TestRuntimePIDLifecycleAndShutdown(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pidFile := filepath.Join(dir, "proxy.pid")
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
pid_file = "`+pidFile+`"
vault {
  address = "http://127.0.0.1:8200"
}
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pidFile); err != nil {
		t.Fatalf("pid file missing: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := rt.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("pid file still exists or stat failed: %v", err)
	}
}

func TestRuntimePersistentCacheLifecycle(t *testing.T) {
	t.Parallel()

	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/token/lookup-self" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if r.Header.Get("X-Vault-Token") == "invalid-token" {
			http.Error(w, "invalid", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"id":"auto-token"}}`))
	}))
	t.Cleanup(vault.Close)

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache.bin")
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
vault { address = "`+vault.URL+`" }
cache { path = "`+cachePath+`" }
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	rt.tokenStore.Set("auto-token")
	if err := rt.Start(); err != nil {
		t.Fatal(err)
	}
	rt.cache.PutTokenResponse("k", "/v1/auth/token/create", vaultclient.Response{StatusCode: http.StatusOK, Body: []byte(`{"auth":{"client_token":"cached-token","lease_duration":60}}`)})
	if err := rt.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	restored, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	restored.tokenStore.Set("auto-token")
	if err := restored.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Shutdown(context.Background()) })
	if _, ok := restored.cache.Get("k"); !ok {
		t.Fatal("expected persistent cache restore")
	}
	if err := restored.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	invalid, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	invalid.tokenStore.Set("invalid-token")
	if err := invalid.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = invalid.Shutdown(context.Background()) })
	if _, ok := invalid.cache.Get("k"); ok {
		t.Fatal("invalid token restored cache")
	}
}

func TestReloadAndProfileHooks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
vault {
  address = "http://127.0.0.1:8200"
}
logging {
  level = "info"
}
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	writeRuntimeFile(t, cfg, `
vault {
  address = "http://127.0.0.1:8200"
}
logging {
  level = "debug"
}
`)
	if err := rt.Reload(); err != nil {
		t.Fatal(err)
	}
	if rt.logLevel != "debug" {
		t.Fatalf("log level = %q", rt.logLevel)
	}
	if err := rt.Profile(); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeLogConfig(t *testing.T) {
	t.Parallel()

	level := "debug"
	format := "json"
	filePath := "proxy.log"
	rotationDuration := time.Hour
	rotationBytes := 123
	maxFiles := 3
	logConfig, err := normalizeLogConfig(&config.LoggingConfig{Level: &level, Format: &format, FilePath: &filePath, RotationDuration: &rotationDuration, RotationBytes: &rotationBytes, MaxFiles: &maxFiles})
	if err != nil {
		t.Fatal(err)
	}
	if logConfig.Level != "debug" || logConfig.Format != "json" || !filepath.IsAbs(logConfig.FilePath) || logConfig.RotationDuration != time.Hour || logConfig.RotationBytes != 123 || logConfig.MaxFiles != 3 {
		t.Fatalf("log config = %#v", logConfig)
	}
}

func TestNormalizeLogFilePathVaultNaming(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path, err := normalizeLogFilePath(dir + string(os.PathSeparator))
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "proxy.log") {
		t.Fatalf("directory log path = %q", path)
	}
	path, err = normalizeLogFilePath(filepath.Join(dir, "proxy"))
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "proxy.log") {
		t.Fatalf("extensionless log path = %q", path)
	}
	path, err = normalizeLogFilePath(filepath.Join(dir, "proxy.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "proxy.txt") {
		t.Fatalf("extension log path = %q", path)
	}
}

func TestRotatingLogWriterRotatesByBytesDurationAndRetention(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "proxy.log")
	w, err := newRotatingLogWriter(LogConfig{FilePath: logPath, RotationDuration: time.Hour, RotationBytes: 5, MaxFiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	baseTime := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	w.now = func() time.Time { return baseTime }
	if _, err := w.Write([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("5678")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "proxy-2026-07-02T12-00-00.log")); err != nil {
		t.Fatalf("byte archive missing: %v", err)
	}
	baseTime = baseTime.Add(2 * time.Hour)
	if _, err := w.Write([]byte("9")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "proxy-*.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || !strings.Contains(matches[0], "14-00-00") {
		t.Fatalf("archives after retention = %#v", matches)
	}
}

func TestRuntimeWritesConfiguredLogFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "proxy.log")
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
vault { address = "http://127.0.0.1:8200" }
logging { file_path = "`+logPath+`" }
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Start(); err != nil {
		t.Fatal(err)
	}
	if err := rt.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "vault-proxy started") || !strings.Contains(string(data), "vault-proxy stopped") {
		t.Fatalf("log file = %q", data)
	}
}

func TestRuntimeLoggerErrorf(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "proxy.log")
	logger, err := newRuntimeLogger(LogConfig{FilePath: logPath, Format: "json"})
	if err != nil {
		t.Fatal(err)
	}
	logger.Errorf("listener serve error: %s", "boom")
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"level":"error"`) || !strings.Contains(string(data), "boom") {
		t.Fatalf("log file = %q", data)
	}
}

func TestBuildSinksUnsupported(t *testing.T) {
	t.Parallel()

	_, err := buildSinks([]config.SinkConfig{{Type: "unknown"}}, nil)
	if err == nil {
		t.Fatal("expected unsupported sink error")
	}
}

func TestCacheExitOnErr(t *testing.T) {
	t.Parallel()

	on := true
	if !(&Runtime{config: &config.Config{Cache: &config.CacheConfig{ExitOnErr: &on}}}).cacheExitOnErr() {
		t.Fatal("expected cache exit_on_err")
	}
	if (&Runtime{config: &config.Config{}}).cacheExitOnErr() {
		t.Fatal("unexpected cache exit_on_err")
	}
}

func TestRuntimeListenerIntegration(t *testing.T) {
	t.Parallel()

	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("X-Vault-Token"); got != "auto" {
			t.Fatalf("token = %q", got)
		}
		if got := r.Header.Get("X-Vault-Namespace"); got != "admin/child" {
			t.Fatalf("namespace = %q", got)
		}
		_, _ = w.Write([]byte("vault-ok"))
	}))
	t.Cleanup(vault.Close)

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
vault {
  address = "`+vault.URL+`"
  namespace = "admin"
}
api_proxy {
  use_auto_auth_token = true
  prepend_configured_namespace = true
  require_request_header = true
}
listener "tcp" {
  address = "127.0.0.1:0"
  tls_disable = true
  enable_quit = true
}
listener "tcp" {
  address = "127.0.0.1:0"
  tls_disable = true
  role = "metrics_only"
}
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	rt.tokenStore.Set("auto")
	if err := rt.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })

	baseURL := "http://" + rt.servers[0].Address()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/v1/sys/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("X-Vault-Namespace", "child")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "vault-ok" {
		t.Fatalf("body = %s", body)
	}

	metricsURL := "http://" + rt.servers[1].Address()
	resp, err = http.Get(metricsURL + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("metrics-only forward status = %d", resp.StatusCode)
	}
	resp, err = http.Get(metricsURL + "/proxy/v1/metrics")
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "vault_proxy_proxy_success") {
		t.Fatalf("metrics body = %s", body)
	}

	resp, err = http.Post(baseURL+"/proxy/v1/quit", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quit status = %d", resp.StatusCode)
	}
	select {
	case <-rt.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("quit did not cancel runtime")
	}
}

func TestExitAfterAuthWritesSinkAndCancels(t *testing.T) {
	t.Parallel()

	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/approle/login" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"sink-token","renewable":false,"lease_duration":0}}`))
	}))
	t.Cleanup(vault.Close)

	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "token")
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
exit_after_auth = true
vault {
  address = "`+vault.URL+`"
}
auto_auth {
  method "approle" {
    role_id = "role"
    secret_id = "secret"
  }
  sink "file" {
    path = "`+sinkPath+`"
  }
}
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-rt.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("runtime not cancelled")
	}
	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "sink-token" {
		t.Fatalf("sink = %q", data)
	}
}

func TestRuntimeStartsAutoAuthLoop(t *testing.T) {
	t.Parallel()

	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/approle/login" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"auto-token","renewable":false,"lease_duration":0}}`))
	}))
	t.Cleanup(vault.Close)

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.hcl")
	writeRuntimeFile(t, cfg, `
vault { address = "`+vault.URL+`" }
auto_auth {
  method "approle" {
    role_id = "role"
    secret_id = "secret"
  }
}
cache { path = "`+filepath.Join(dir, "cache.bin")+`" }
`)
	rt, err := New(context.Background(), Options{ConfigPaths: []string{cfg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })
	deadline := time.After(time.Second)
	for rt.tokenStore.Token() == "" {
		select {
		case <-deadline:
			t.Fatal("auto-auth did not set token")
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func writeRuntimeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
