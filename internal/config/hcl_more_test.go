package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadHCLAllBlocks(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.hcl")
	writeFile(t, path, `
pid_file = "proxy.pid"
exit_after_auth = true
log_level = "trace"
log_format = "json"
log_file = "proxy.log"
log_rotate_duration = "2h"
log_rotate_bytes = 42
log_rotate_max_files = 4
vault {
  address = "https://vault.example.com"
  ca_cert = "ca.pem"
  ca_path = "certs"
  client_cert = "client.pem"
  client_key = "client-key.pem"
  tls_skip_verify = true
  tls_server_name = "vault.internal"
  namespace = "admin"
  max_retries = 2
  max_idle_connections = 3
  disable_keep_alives = true
  retry_wait_min = "1s"
  retry_wait_max = "2s"
}
auto_auth {
  exit_on_err = true
  enable_reauth_on_new_credentials = true
  method "approle" {
    role_id = "role"
    secret_id = "secret"
    remove_secret_id_file_after_reading = true
  }
  sink "file" {
    path = "token"
    mode = "0600"
  }
}
api_proxy {
  use_auto_auth_token = true
  prepend_configured_namespace = true
  require_request_header = true
}
cache {
  enabled = true
  disable_caching_dynamic_secrets = true
  cache_static_secrets = true
  persistent_type = "kubernetes"
  path = "cache.bin"
  keep_after_import = true
  exit_on_err = true
}
listener "unix" {
  socket_path = "proxy.sock"
  role = "metrics_only"
  read_timeout = "1s"
  write_timeout = "2s"
}
telemetry {
  prometheus_retention_time = "30s"
}
logging {
  level = "debug"
  format = "standard"
  file_path = "log.txt"
  rotation_duration = "3h"
  rotation_bytes = 99
  max_files = 5
}
`)
	cfg, err := LoadFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoAuth == nil || len(cfg.AutoAuth.Methods) != 1 || len(cfg.AutoAuth.Sinks) != 1 {
		t.Fatalf("auto_auth = %#v", cfg.AutoAuth)
	}
	if cfg.Cache == nil || cfg.Cache.PersistentType == nil || *cfg.Cache.PersistentType != "kubernetes" {
		t.Fatalf("cache = %#v", cfg.Cache)
	}
	if cfg.Telemetry == nil || cfg.Telemetry.PrometheusRetentionTime == nil || *cfg.Telemetry.PrometheusRetentionTime != 30*time.Second {
		t.Fatalf("telemetry = %#v", cfg.Telemetry)
	}
	if cfg.Listeners[0].ReadTimeout == nil || *cfg.Listeners[0].ReadTimeout != time.Second {
		t.Fatalf("listener = %#v", cfg.Listeners[0])
	}
	if got := cfg.AutoAuth.Methods[0].Options["remove_secret_id_file_after_reading"]; got != true {
		t.Fatalf("method option = %#v", got)
	}
}

func TestLoadOfficialProxyHCLSyntax(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "official.hcl")
	writeFile(t, path, `
disable_keep_alives = ["proxying"]
vault {
  address = "https://vault.example.com"
  retry {
    num_retries = 5
  }
}

auto_auth {
  method {
    type = "approle"
    min_backoff = "1s"
    max_backoff = "5m"
    config = {
      role_id_file_path = "roleid"
      secret_id_file_path = "secretid"
      remove_secret_id_file_after_reading = false
    }
  }
  sinks {
    sink {
      type = "file"
      wrap_ttl = "5m"
      config = { path = "token" }
    }
  }
}
api_proxy {
  use_auto_auth_token = "force"
  enforce_consistency = "always"
  when_inconsistent = "retry"
}
cache {
  cache_static_secrets = true
  static_secret_token_capability_refresh_interval = "1m"
  static_secret_token_capability_refresh_behavior = "pessimistic"
  persist "kubernetes" {
    path = "cache"
    keep_after_import = true
    service_account_token_file = "sa-token"
  }
}
listener "unix" {
  address = "proxy.sock"
  proxy_api { enable_quit = true }
}
`)
	cfg, err := LoadFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Vault.MaxRetries == nil || *cfg.Vault.MaxRetries != 5 {
		t.Fatalf("retry = %#v", cfg.Vault)
	}
	if cfg.AutoAuth.Methods[0].Type != "approle" || cfg.AutoAuth.Methods[0].Options["role_id_file_path"] != "roleid" {
		t.Fatalf("method = %#v", cfg.AutoAuth.Methods[0])
	}
	if cfg.AutoAuth.Sinks[0].Options["path"] != "token" || cfg.AutoAuth.Sinks[0].Options["wrap_ttl"] != "5m" {
		t.Fatalf("sink = %#v", cfg.AutoAuth.Sinks[0])
	}
	if cfg.Cache.PersistentType == nil || *cfg.Cache.PersistentType != "kubernetes" || cfg.Cache.ServiceAccountTokenFile == nil {
		t.Fatalf("cache = %#v", cfg.Cache)
	}
	if cfg.Listeners[0].EnableQuit == nil || !*cfg.Listeners[0].EnableQuit {
		t.Fatalf("listener = %#v", cfg.Listeners[0])
	}
}

func TestLoadTier1ListenerHCLSyntax(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "listener.hcl")
	writeFile(t, path, `
vault { address = "https://vault.example.com" }
listener "tcp" {
  tls_disable = true
  http_read_header_timeout = "10s"
  http_idle_timeout = "5m"
  max_request_size = 1024
  max_token_header_size = 64
  max_request_duration = "1m"
  tls_min_version = "tls12"
  tls_max_version = "tls13"
  tls_cipher_suites = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
  tls_client_ca_file = "ca.pem"
  tls_require_and_verify_client_cert = true
  custom_response_headers {
    default = { "Strict-Transport-Security" = ["max-age=1"] }
  }
}
`)
	cfg, err := LoadFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	listener := cfg.Listeners[0]
	if listener.Address != nil || listener.ReadHeaderTimeout == nil || *listener.MaxRequestSize != 1024 || listener.TLSMinVersion == nil || listener.CustomResponseHeaders["default"]["Strict-Transport-Security"][0] != "max-age=1" {
		t.Fatalf("listener = %#v", listener)
	}
}

func TestPersistOptionHelpers(t *testing.T) {
	t.Parallel()

	var cfg CacheConfig
	applyPersistOptions(&cfg, map[string]any{"type": "kubernetes", "path": "cache", "keep_after_import": "true", "exit_on_err": false, "service_account_token_file": "sa"})
	if cfg.PersistentType == nil || *cfg.PersistentType != "kubernetes" || cfg.Path == nil || *cfg.Path != "cache" || cfg.KeepAfterImport == nil || !*cfg.KeepAfterImport || cfg.ExitOnErr == nil || *cfg.ExitOnErr || cfg.ServiceAccountTokenFile == nil {
		t.Fatalf("cfg = %#v", cfg)
	}
	if got := stringFromAny(123); got != "123" {
		t.Fatalf("stringFromAny = %q", got)
	}
	if got := stringFromAny(nil); got != "" {
		t.Fatalf("stringFromAny nil = %q", got)
	}
	if value, ok := boolFromAny("false"); !ok || value {
		t.Fatalf("boolFromAny false = %v %v", value, ok)
	}
	if _, ok := boolFromAny("not-bool"); ok {
		t.Fatal("unexpected bool parse")
	}
}

func TestLoadOfficialProxyJSONSyntax(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "official.json")
	writeFile(t, path, `{
  "vault": {"address":"https://vault.example.com"},
  "auto_auth": {
    "method": [{"type":"approle","config":{"role_id_file_path":"roleid"}}],
    "sinks": [{"sink":{"type":"file","wrap_ttl":"5m","config":{"path":"token"}}}]
  },
  "api_proxy": {"use_auto_auth_token": true},
  "cache": {"persist":{"type":"kubernetes","path":"cache"}},
  "listener": [{"type":"tcp","address":"127.0.0.1:8200","proxy_api":{"enable_quit":true}}]
}`)
	cfg, err := LoadFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIProxy.UseAutoAuthToken == nil || *cfg.APIProxy.UseAutoAuthToken != "true" {
		t.Fatalf("api_proxy = %#v", cfg.APIProxy)
	}
	if cfg.AutoAuth.Sinks[0].Options["path"] != "token" || cfg.Cache.Path == nil || *cfg.Cache.Path != "cache" || cfg.Listeners[0].EnableQuit == nil || !*cfg.Listeners[0].EnableQuit {
		t.Fatalf("cfg = %#v", cfg)
	}
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	badJSON := filepath.Join(dir, "bad.json")
	writeFile(t, badJSON, `{`)
	if _, err := LoadFiles([]string{badJSON}); err == nil {
		t.Fatal("expected JSON error")
	}
	badHCL := filepath.Join(dir, "bad.hcl")
	writeFile(t, badHCL, `vault { address = true }`)
	if _, err := LoadFiles([]string{badHCL}); err == nil {
		t.Fatal("expected HCL type error")
	}
	unsupported := filepath.Join(dir, "bad.txt")
	writeFile(t, unsupported, ``)
	if _, err := LoadFiles([]string{unsupported}); err == nil {
		t.Fatal("expected unsupported extension")
	}
	missing := filepath.Join(dir, "missing.hcl")
	if _, err := LoadFiles([]string{missing}); err == nil {
		t.Fatal("expected missing path")
	}
}

func TestEnvBoolIntParsing(t *testing.T) {
	t.Parallel()

	cfg := &Config{}
	ApplyEnv(cfg, func(key string) (string, bool) {
		values := map[string]string{
			"VAULT_SKIP_VERIFY":               "true",
			"VAULT_MAX_RETRIES":               "7",
			"VAULT_MAX_IDLE_CONNECTIONS":      "11",
			"VAULT_PROXY_DISABLE_KEEP_ALIVES": "auto-auth,proxying",
		}
		v, ok := values[key]
		return v, ok
	})
	if cfg.Vault.TLSSkipVerify == nil || !*cfg.Vault.TLSSkipVerify || *cfg.Vault.MaxRetries != 7 || *cfg.Vault.MaxIdleConnections != 11 || len(cfg.DisableKeepAlives) != 2 {
		t.Fatalf("env = %#v", cfg)
	}
}

func TestMergeNestedConfigs(t *testing.T) {
	t.Parallel()

	a := &Config{AutoAuth: &AutoAuthConfig{}, Cache: &CacheConfig{}, Telemetry: &TelemetryConfig{}}
	b := &Config{AutoAuth: &AutoAuthConfig{Methods: []AuthMethodConfig{{Type: "token_file"}}}, Cache: &CacheConfig{Enabled: ptr(true)}, Telemetry: &TelemetryConfig{PrometheusRetentionTime: ptr(time.Second)}}
	a.Merge(b)
	if len(a.AutoAuth.Methods) != 1 || a.Cache.Enabled == nil || a.Telemetry.PrometheusRetentionTime == nil {
		t.Fatalf("merge = %#v", a)
	}
}

func TestSupportedConfigFile(t *testing.T) {
	t.Parallel()

	if !supportedConfigFile("a.HCL") || !supportedConfigFile("a.JSON") || supportedConfigFile("a.txt") {
		t.Fatal("unexpected support result")
	}
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
