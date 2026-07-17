package parity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const defaultVaultVersion = "v2.0.3"

func TestCLIHelpParityRequiresVaultCLI(t *testing.T) {
	t.Parallel()

	requireVaultCLI(t)
	vaultOut, err := exec.Command("vault", "proxy", "-h").CombinedOutput()
	if err != nil {
		t.Fatalf("vault proxy help failed: %v\n%s", err, vaultOut)
	}
	proxyOut, err := exec.Command("go", "run", "../../cmd/vault-proxy", "-h").CombinedOutput()
	if err == nil {
		t.Fatalf("vault-proxy help unexpectedly exited zero; output=%s", proxyOut)
	}
	for _, term := range []string{"config", "log-level", "exit-after-auth"} {
		if !strings.Contains(string(proxyOut), term) {
			t.Fatalf("vault-proxy help missing %q: %s", term, proxyOut)
		}
	}
	if !strings.Contains(string(vaultOut), "config") {
		t.Fatalf("vault proxy help missing config: %s", vaultOut)
	}
}

func TestProxyParityHarnessRequiresVaultCLI(t *testing.T) {
	requireVaultCLI(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vaultAddr := randomTCPAddress(t)
	vaultURL := "http://" + vaultAddr
	vaultCmd := exec.CommandContext(ctx, "vault", "server", "-dev", "-dev-root-token-id=root", "-dev-listen-address="+vaultAddr)
	vaultOutput := &bytes.Buffer{}
	vaultCmd.Stdout = vaultOutput
	vaultCmd.Stderr = vaultOutput
	if err := vaultCmd.Start(); err != nil {
		t.Fatalf("start vault dev server: %v", err)
	}
	t.Cleanup(func() { stopProcess(t, vaultCmd, vaultOutput) })
	waitForHTTP(t, ctx, vaultURL+"/v1/sys/health")

	proxyAddr := randomTCPAddress(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "proxy.hcl")
	writeFile(t, configPath, fmt.Sprintf(`vault { address = %q }
listener "tcp" {
  address = %q
  tls_disable = true
  enable_quit = true
}
`, vaultURL, proxyAddr))
	proxyURL := "http://" + proxyAddr
	proxyCmd := exec.CommandContext(ctx, "go", "run", "../../cmd/vault-proxy", "-config", configPath)
	proxyOutput := &bytes.Buffer{}
	proxyCmd.Stdout = proxyOutput
	proxyCmd.Stderr = proxyOutput
	if err := proxyCmd.Start(); err != nil {
		t.Fatalf("start vault-proxy: %v", err)
	}
	t.Cleanup(func() { stopProcess(t, proxyCmd, proxyOutput) })
	waitForHTTP(t, ctx, proxyURL+"/proxy/v1/metrics")

	directStatus, directBody := get(t, vaultURL+"/v1/sys/health")
	proxyStatus, proxyBody := get(t, proxyURL+"/v1/sys/health")
	if proxyStatus != directStatus || healthSummary(t, proxyBody) != healthSummary(t, directBody) {
		t.Fatalf("forward parity mismatch: vault=%d %s proxy=%d %s", directStatus, directBody, proxyStatus, proxyBody)
	}

	metricsStatus, metricsBody := get(t, proxyURL+"/proxy/v1/metrics")
	if metricsStatus != http.StatusOK || !strings.Contains(string(metricsBody), "vault_proxy_proxy_success") {
		t.Fatalf("metrics response = %d %s", metricsStatus, metricsBody)
	}
	resp, err := http.Post(proxyURL+"/proxy/v1/cache-clear", "application/json", strings.NewReader(`{"type":"all"}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	cacheClearBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(cacheClearBody), `"ok":true`) {
		t.Fatalf("cache-clear response = %d %s", resp.StatusCode, cacheClearBody)
	}
	resp, err = http.Post(proxyURL+"/proxy/v1/quit", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quit response = %d", resp.StatusCode)
	}
	if err := proxyCmd.Wait(); err != nil {
		t.Fatalf("proxy did not exit cleanly: %v\n%s", err, proxyOutput.String())
	}
}

func TestLogFileNamingParityRequiresVaultCLI(t *testing.T) {
	requireVaultCLI(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	proxyLogDir := filepath.Join(dir, "proxy-logs")
	if err := os.Mkdir(proxyLogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	proxyAddr := randomTCPAddress(t)
	proxyURL := "http://" + proxyAddr
	proxyConfig := filepath.Join(dir, "standalone-proxy.hcl")
	writeFile(t, proxyConfig, `log_file = "`+proxyLogDir+string(os.PathSeparator)+`"
log_rotate_bytes = 1
log_rotate_max_files = 1
vault { address = "http://127.0.0.1:8200" }
listener "tcp" {
  address = "`+proxyAddr+`"
  tls_disable = true
  enable_quit = true
}
`)

	proxyCmd := exec.CommandContext(ctx, "go", "run", "../../cmd/vault-proxy", "-config", proxyConfig)
	proxyOutput := &bytes.Buffer{}
	proxyCmd.Stdout = proxyOutput
	proxyCmd.Stderr = proxyOutput
	if err := proxyCmd.Start(); err != nil {
		t.Fatalf("start vault-proxy: %v", err)
	}
	t.Cleanup(func() { stopProcess(t, proxyCmd, proxyOutput) })
	waitForHTTP(t, ctx, proxyURL+"/proxy/v1/metrics")
	waitForFile(t, ctx, filepath.Join(proxyLogDir, "proxy.log"))
	resp, err := http.Post(proxyURL+"/proxy/v1/quit", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	waitForGlob(t, ctx, filepath.Join(proxyLogDir, "proxy-*.log"))
	if err := proxyCmd.Wait(); err != nil {
		t.Fatalf("proxy did not exit cleanly: %v\n%s", err, proxyOutput.String())
	}
}

func TestProxyConsistencyHarnessWithFakeVaultRequiresVaultCLI(t *testing.T) {
	requireVaultCLI(t)

	var seen []http.Header
	var calls int
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Clone())
		calls++
		w.Header().Set("X-Vault-Index", "idx-1")
		if calls == 2 {
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = w.Write([]byte("stale"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(vault.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proxyAddr := randomTCPAddress(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "proxy.hcl")
	writeFile(t, configPath, fmt.Sprintf(`vault { address = %q }
api_proxy {
  enforce_consistency = "always"
  when_inconsistent = "retry"
}
listener "tcp" {
  address = %q
  tls_disable = true
  enable_quit = true
}
`, vault.URL, proxyAddr))
	proxyURL := "http://" + proxyAddr
	proxyCmd := exec.CommandContext(ctx, "go", "run", "../../cmd/vault-proxy", "-config", configPath)
	proxyOutput := &bytes.Buffer{}
	proxyCmd.Stdout = proxyOutput
	proxyCmd.Stderr = proxyOutput
	if err := proxyCmd.Start(); err != nil {
		t.Fatalf("start vault-proxy: %v", err)
	}
	t.Cleanup(func() { stopProcess(t, proxyCmd, proxyOutput) })
	waitForHTTP(t, ctx, proxyURL+"/proxy/v1/metrics")

	status, _ := get(t, proxyURL+"/v1/secret/data/app")
	if status != http.StatusOK {
		t.Fatalf("first status = %d", status)
	}
	status, _ = get(t, proxyURL+"/v1/secret/data/app")
	if status != http.StatusOK {
		t.Fatalf("retry status = %d", status)
	}
	if len(seen) != 3 {
		t.Fatalf("vault calls = %d", len(seen))
	}
	if got := seen[1].Get("X-Vault-Index"); got != "idx-1" {
		t.Fatalf("index header = %q", got)
	}
	resp, err := http.Post(proxyURL+"/proxy/v1/quit", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if err := proxyCmd.Wait(); err != nil {
		t.Fatalf("proxy did not exit cleanly: %v\n%s", err, proxyOutput.String())
	}
}

func TestStaticCacheHeadersHarnessRequiresVaultCLI(t *testing.T) {
	requireVaultCLI(t)

	var secretReads int
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sys/internal/ui/mounts":
			_, _ = w.Write([]byte(`{"data":{"kv/":{"type":"kv","options":{"version":"2"}}}}`))
		case "/v1/sys/capabilities-self":
			_, _ = w.Write([]byte(`{"capabilities":["read"]}`))
		case "/v1/kv/data/app":
			secretReads++
			_, _ = w.Write([]byte(`{"data":{"data":{"value":"secret"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(vault.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proxyAddr := randomTCPAddress(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "proxy.hcl")
	writeFile(t, configPath, fmt.Sprintf(`vault { address = %q }
cache { cache_static_secrets = true }
listener "tcp" {
  address = %q
  tls_disable = true
  enable_quit = true
}
`, vault.URL, proxyAddr))
	proxyURL := "http://" + proxyAddr
	proxyCmd := exec.CommandContext(ctx, "go", "run", "../../cmd/vault-proxy", "-config", configPath)
	proxyOutput := &bytes.Buffer{}
	proxyCmd.Stdout = proxyOutput
	proxyCmd.Stderr = proxyOutput
	if err := proxyCmd.Start(); err != nil {
		t.Fatalf("start vault-proxy: %v", err)
	}
	t.Cleanup(func() { stopProcess(t, proxyCmd, proxyOutput) })
	waitForHTTP(t, ctx, proxyURL+"/proxy/v1/metrics")

	first := getResponseHeaders(t, proxyURL+"/v1/kv/data/app", "tok")
	if first.Get("X-Cache") != "MISS" {
		t.Fatalf("miss header = %q", first.Get("X-Cache"))
	}
	second := getResponseHeaders(t, proxyURL+"/v1/kv/data/app", "tok")
	if second.Get("X-Cache") != "HIT" || second.Get("Age") == "" {
		t.Fatalf("hit headers X-Cache=%q Age=%q", second.Get("X-Cache"), second.Get("Age"))
	}
	if secretReads != 1 {
		t.Fatalf("secret reads = %d", secretReads)
	}
	resp, err := http.Post(proxyURL+"/proxy/v1/quit", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if err := proxyCmd.Wait(); err != nil {
		t.Fatalf("proxy did not exit cleanly: %v\n%s", err, proxyOutput.String())
	}
}

func TestListenerTier1ConfigHarnessRequiresVaultCLI(t *testing.T) {
	requireVaultCLI(t)

	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(vault.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proxyAddr := randomTCPAddress(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "proxy.hcl")
	writeFile(t, configPath, fmt.Sprintf(`vault { address = %q }
listener "tcp" {
  address = %q
  tls_disable = true
  http_read_header_timeout = "1s"
  http_idle_timeout = "1s"
  max_token_header_size = 3
  max_request_size = 1024
  max_request_duration = "5s"
  enable_quit = true
}
`, vault.URL, proxyAddr))
	proxyURL := "http://" + proxyAddr
	proxyCmd := exec.CommandContext(ctx, "go", "run", "../../cmd/vault-proxy", "-config", configPath)
	proxyOutput := &bytes.Buffer{}
	proxyCmd.Stdout = proxyOutput
	proxyCmd.Stderr = proxyOutput
	if err := proxyCmd.Start(); err != nil {
		t.Fatalf("start vault-proxy: %v", err)
	}
	t.Cleanup(func() { stopProcess(t, proxyCmd, proxyOutput) })
	waitForHTTP(t, ctx, proxyURL+"/proxy/v1/metrics")
	req, err := http.NewRequest(http.MethodGet, proxyURL+"/v1/sys/health", nil)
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
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	resp, err = http.Post(proxyURL+"/proxy/v1/quit", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_ = resp.Body.Close()
	if err := proxyCmd.Wait(); err != nil {
		t.Fatalf("proxy did not exit cleanly: %v\n%s", err, proxyOutput.String())
	}
}

func requireVaultCLI(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("vault"); err != nil {
		t.Fatalf("vault CLI is required for parity tests: %v", err)
	}
	versionOut, err := exec.Command("vault", "version").CombinedOutput()
	if err != nil {
		t.Fatalf("vault version failed: %v\n%s", err, versionOut)
	}
	expected := os.Getenv("VAULT_PROXY_PARITY_VAULT_VERSION")
	if expected == "" {
		expected = defaultVaultVersion
	}
	if !strings.Contains(string(versionOut), "Vault "+expected+" ") && !strings.Contains(string(versionOut), "Vault "+expected+"\n") {
		t.Fatalf("vault CLI version mismatch: expected %s from VAULT_PROXY_PARITY_VAULT_VERSION, got %s", expected, strings.TrimSpace(string(versionOut)))
	}
}

func randomTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func waitForHTTP(t *testing.T, ctx context.Context, url string) {
	t.Helper()
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %s: %v", url, ctx.Err())
		default:
		}
		resp, err := http.Get(url)
		if err == nil && resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode < http.StatusInternalServerError {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitForFile(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %s: %v", path, ctx.Err())
		default:
		}
		if info, err := os.Stat(path); err == nil && info.Size() > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitForGlob(t *testing.T, ctx context.Context, pattern string) {
	t.Helper()
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %s: %v", pattern, ctx.Err())
		default:
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func get(t *testing.T, url string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(url)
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
	return resp.StatusCode, body
}

func getResponseHeaders(t *testing.T, url string, token string) http.Header {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.Header.Clone()
}

func healthSummary(t *testing.T, body []byte) string {
	t.Helper()
	var health struct {
		Initialized bool   `json:"initialized"`
		Sealed      bool   `json:"sealed"`
		Version     string `json:"version"`
		ClusterID   string `json:"cluster_id"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("initialized=%v sealed=%v version=%s cluster=%s", health.Initialized, health.Sealed, health.Version, health.ClusterID)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stopProcess(t *testing.T, cmd *exec.Cmd, output *bytes.Buffer) {
	t.Helper()
	if cmd.Process == nil || cmd.ProcessState != nil {
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		if err := <-done; err != nil {
			t.Logf("killed process: %v\n%s", err, output.String())
		}
	}
}
