package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
)

func TestParseFlags(t *testing.T) {
	t.Parallel()

	cli, err := ParseFlags([]string{
		"-config", "a.hcl",
		"-config=b.hcl",
		"-vault-addr", "https://vault.example.com",
		"-namespace", "admin",
		"-log-level", "debug",
		"-log-rotate-bytes", "1024",
		"-exit-after-auth",
	}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("ParseFlags returned error: %v", err)
	}
	if got := strings.Join(cli.ConfigPaths, ","); got != "a.hcl,b.hcl" {
		t.Fatalf("config paths = %q", got)
	}
	if cli.Overrides.VaultAddress == nil || *cli.Overrides.VaultAddress != "https://vault.example.com" {
		t.Fatalf("vault addr override not set")
	}
	if cli.Overrides.VaultNamespace == nil || *cli.Overrides.VaultNamespace != "admin" {
		t.Fatalf("vault namespace override not set")
	}
	if cli.Overrides.LogLevel == nil || *cli.Overrides.LogLevel != "debug" {
		t.Fatalf("log level override not set")
	}
	if cli.Overrides.LogRotateBytes == nil || *cli.Overrides.LogRotateBytes != 1024 {
		t.Fatalf("log rotate bytes override not set")
	}
	if cli.Overrides.ExitAfterAuth == nil || !*cli.Overrides.ExitAfterAuth {
		t.Fatalf("exit-after-auth override not set")
	}
}

func TestLoadAppliesVaultDefaults(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.hcl")
	writeFile(t, path, `
listener "tcp" {
  address = "127.0.0.1:8200"
  tls_disable = true
}`)
	cfg, err := Load([]string{path}, nil, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Vault == nil || cfg.Vault.Address == nil || *cfg.Vault.Address != "https://127.0.0.1:8200" {
		t.Fatalf("vault default = %#v", cfg.Vault)
	}
}

func TestParseFlagsRequiresConfig(t *testing.T) {
	t.Parallel()

	_, err := ParseFlags(nil, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "config") {
		t.Fatalf("expected config error, got %v", err)
	}
}

func TestLoadFilesComposesRepeatedInputsAndDirectories(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "01-base.hcl"), `
vault {
  address = "https://config.example.com"
  max_retries = 1
}

listener "tcp" {
  address = "127.0.0.1:8200"
  tls_disable = true
}
`)
	writeFile(t, filepath.Join(dir, "02-override.json"), `{
  "vault": {"address": "https://dir.example.com", "namespace": "team"},
  "logging": {"level": "info", "format": "json"}
}`)
	extra := filepath.Join(dir, "extra.hcl")
	writeFile(t, extra, `
api_proxy {
  use_auto_auth_token = "force"
  prepend_configured_namespace = true
}
`)

	cfg, err := LoadFiles([]string{dir, extra})
	if err != nil {
		t.Fatalf("LoadFiles returned error: %v", err)
	}
	if cfg.Vault == nil || cfg.Vault.Address == nil || *cfg.Vault.Address != "https://dir.example.com" {
		t.Fatalf("merged vault address = %#v", cfg.Vault)
	}
	if cfg.Vault.Namespace == nil || *cfg.Vault.Namespace != "team" {
		t.Fatalf("merged namespace = %#v", cfg.Vault.Namespace)
	}
	if len(cfg.Listeners) != 1 || cfg.Listeners[0].Address == nil || *cfg.Listeners[0].Address != "127.0.0.1:8200" {
		t.Fatalf("listeners = %#v", cfg.Listeners)
	}
	if cfg.APIProxy == nil || cfg.APIProxy.UseAutoAuthToken == nil || *cfg.APIProxy.UseAutoAuthToken != "force" {
		t.Fatalf("api proxy = %#v", cfg.APIProxy)
	}
}

func TestLoadAppliesEnvAndCLIOverConfig(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.hcl")
	writeFile(t, path, `
vault {
  address = "https://config.example.com"
  namespace = "config-ns"
}
logging {
  level = "info"
}
`)
	lookup := func(key string) (string, bool) {
		values := map[string]string{
			"VAULT_ADDR":      "https://env.example.com",
			"VAULT_NAMESPACE": "env-ns",
			"VAULT_LOG_LEVEL": "warn",
		}
		value, ok := values[key]
		return value, ok
	}
	cfg, err := Load([]string{path}, lookup, Overrides{
		VaultAddress: ptr("https://cli.example.com"),
		LogLevel:     ptr("debug"),
	})
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if got := *cfg.Vault.Address; got != "https://cli.example.com" {
		t.Fatalf("address = %q", got)
	}
	if got := *cfg.Vault.Namespace; got != "env-ns" {
		t.Fatalf("namespace = %q", got)
	}
	if got := *cfg.Logging.Level; got != "debug" {
		t.Fatalf("log level = %q", got)
	}
}

func TestValidateReportsFailures(t *testing.T) {
	t.Parallel()

	cfg := &Config{
		Vault: &VaultConfig{ClientCert: ptr("client.pem")},
		APIProxy: &APIProxyConfig{
			UseAutoAuthToken: ptr("always"),
		},
		Listeners: []ListenerConfig{{Type: "tcp", Role: ptr("admin")}},
		Logging:   &LoggingConfig{Level: ptr("verbose")},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error")
	}
	message := err.Error()
	for _, want := range []string{"vault.address", "client_key", "use_auto_auth_token", "listener[0].role", "logging.level"} {
		if !strings.Contains(message, want) {
			t.Fatalf("validation error %q missing %q", message, want)
		}
	}
}

func TestValidateReportsTier1ListenerFailures(t *testing.T) {
	t.Parallel()

	negative := -1
	maxIdle := -1
	requireClient := true
	disableClient := true
	cfg := &Config{
		Vault: &VaultConfig{Address: ptr("https://vault.example.com"), ClientKey: ptr("client-key.pem"), MaxIdleConnections: &maxIdle},
		APIProxy: &APIProxyConfig{
			EnforceConsistency: ptr("sometimes"),
			WhenInconsistent:   ptr("panic"),
		},
		Cache: &CacheConfig{StaticSecretCapabilityRefreshBehavior: ptr("strict")},
		Listeners: []ListenerConfig{{
			Type:                 "unix",
			TLSMinVersion:        ptr("ssl3"),
			TLSMaxVersion:        ptr("tls14"),
			TLSRequireClientCert: &requireClient,
			TLSDisableClientCert: &disableClient,
			MaxRequestSize:       int64Ptr(-1),
			MaxTokenHeaderSize:   int64Ptr(-1),
			CustomResponseHeaders: map[string]map[string][]string{
				"default": {"X-Vault-Bad": {"no"}},
			},
		}},
		Logging: &LoggingConfig{Format: ptr("xml"), RotationBytes: &negative, MaxFiles: &negative},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error")
	}
	message := err.Error()
	for _, want := range []string{"client_cert", "max_idle_connections", "enforce_consistency", "when_inconsistent", "refresh_behavior", "socket_path", "tls_require", "tls_min_version", "tls_max_version", "max_request_size", "max_token_header_size", "X-Vault", "logging.format", "rotation_bytes", "max_files"} {
		if !strings.Contains(message, want) {
			t.Fatalf("validation error %q missing %q", message, want)
		}
	}
}

func TestBodyContentRequiresBody(t *testing.T) {
	t.Parallel()

	if _, err := bodyContent(nil, &hcl.BodySchema{}); err == nil {
		t.Fatal("expected nil body error")
	}
}

func TestValidateSuccess(t *testing.T) {
	t.Parallel()

	addr := "http://127.0.0.1:8200"
	role := "default"
	listenerAddr := "127.0.0.1:0"
	cfg := &Config{Vault: &VaultConfig{Address: &addr}, Listeners: []ListenerConfig{{Type: "tcp", Address: &listenerAddr, Role: &role}}, Logging: &LoggingConfig{Level: ptr("info"), Format: ptr("json")}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func int64Ptr(v int64) *int64 { return &v }
