package config

import "time"

// Config is the effective vault-proxy configuration after file composition,
// environment overrides, and CLI overrides are applied.
type Config struct {
	Vault                  *VaultConfig     `json:"vault,omitempty"`
	AutoAuth               *AutoAuthConfig  `json:"auto_auth,omitempty"`
	APIProxy               *APIProxyConfig  `json:"api_proxy,omitempty"`
	Cache                  *CacheConfig     `json:"cache,omitempty"`
	Listeners              []ListenerConfig `json:"listener,omitempty"`
	Telemetry              *TelemetryConfig `json:"telemetry,omitempty"`
	Logging                *LoggingConfig   `json:"logging,omitempty"`
	PIDFile                *string          `json:"pid_file,omitempty"`
	ExitAfterAuth          *bool            `json:"exit_after_auth,omitempty"`
	DisableIdleConnections []string         `json:"disable_idle_connections,omitempty"`
	DisableKeepAlives      []string         `json:"disable_keep_alives,omitempty"`
}

type VaultConfig struct {
	Address            *string        `json:"address,omitempty"`
	CACert             *string        `json:"ca_cert,omitempty"`
	CAPath             *string        `json:"ca_path,omitempty"`
	ClientCert         *string        `json:"client_cert,omitempty"`
	ClientKey          *string        `json:"client_key,omitempty"`
	TLSSkipVerify      *bool          `json:"tls_skip_verify,omitempty"`
	TLSServerName      *string        `json:"tls_server_name,omitempty"`
	Namespace          *string        `json:"namespace,omitempty"`
	MaxRetries         *int           `json:"max_retries,omitempty"`
	MaxIdleConnections *int           `json:"max_idle_connections,omitempty"`
	DisableKeepAlives  *bool          `json:"disable_keep_alives,omitempty"`
	RetryWaitMin       *time.Duration `json:"retry_wait_min,omitempty"`
	RetryWaitMax       *time.Duration `json:"retry_wait_max,omitempty"`
}

type AutoAuthConfig struct {
	ExitOnErr                    *bool              `json:"exit_on_err,omitempty"`
	EnableReauthOnNewCredentials *bool              `json:"enable_reauth_on_new_credentials,omitempty"`
	Methods                      []AuthMethodConfig `json:"method,omitempty"`
	Sinks                        []SinkConfig       `json:"sink,omitempty"`
}

type AuthMethodConfig struct {
	Type    string         `json:"type"`
	Options map[string]any `json:"config,omitempty"`
}

type SinkConfig struct {
	Type    string         `json:"type"`
	Options map[string]any `json:"config,omitempty"`
}

type APIProxyConfig struct {
	UseAutoAuthToken            *string `json:"use_auto_auth_token,omitempty"`
	PrependConfiguredNamespace  *bool   `json:"prepend_configured_namespace,omitempty"`
	RequireRequestHeaderDefault *bool   `json:"require_request_header,omitempty"`
	EnforceConsistency          *string `json:"enforce_consistency,omitempty"`
	WhenInconsistent            *string `json:"when_inconsistent,omitempty"`
}

type CacheConfig struct {
	Enabled                               *bool          `json:"enabled,omitempty"`
	DisableCachingDynamicSecrets          *bool          `json:"disable_caching_dynamic_secrets,omitempty"`
	CacheStaticSecrets                    *bool          `json:"cache_static_secrets,omitempty"`
	PersistentType                        *string        `json:"persistent_type,omitempty"`
	Path                                  *string        `json:"path,omitempty"`
	KeepAfterImport                       *bool          `json:"keep_after_import,omitempty"`
	ExitOnErr                             *bool          `json:"exit_on_err,omitempty"`
	ServiceAccountTokenFile               *string        `json:"service_account_token_file,omitempty"`
	StaticSecretCapabilityRefreshInterval *time.Duration `json:"static_secret_token_capability_refresh_interval,omitempty"`
	StaticSecretCapabilityRefreshBehavior *string        `json:"static_secret_token_capability_refresh_behavior,omitempty"`
}

type ListenerConfig struct {
	Type                  string                         `json:"type"`
	Address               *string                        `json:"address,omitempty"`
	SocketPath            *string                        `json:"socket_path,omitempty"`
	TLSDisable            *bool                          `json:"tls_disable,omitempty"`
	TLSCertFile           *string                        `json:"tls_cert_file,omitempty"`
	TLSKeyFile            *string                        `json:"tls_key_file,omitempty"`
	TLSMinVersion         *string                        `json:"tls_min_version,omitempty"`
	TLSMaxVersion         *string                        `json:"tls_max_version,omitempty"`
	TLSCipherSuites       *string                        `json:"tls_cipher_suites,omitempty"`
	TLSClientCAFile       *string                        `json:"tls_client_ca_file,omitempty"`
	TLSRequireClientCert  *bool                          `json:"tls_require_and_verify_client_cert,omitempty"`
	TLSDisableClientCert  *bool                          `json:"tls_disable_client_certs,omitempty"`
	Role                  *string                        `json:"role,omitempty"`
	RequireRequestHeader  *bool                          `json:"require_request_header,omitempty"`
	EnableQuit            *bool                          `json:"enable_quit,omitempty"`
	ReadTimeout           *time.Duration                 `json:"read_timeout,omitempty"`
	ReadHeaderTimeout     *time.Duration                 `json:"http_read_header_timeout,omitempty"`
	IdleTimeout           *time.Duration                 `json:"http_idle_timeout,omitempty"`
	WriteTimeout          *time.Duration                 `json:"write_timeout,omitempty"`
	MaxRequestSize        *int64                         `json:"max_request_size,omitempty"`
	MaxTokenHeaderSize    *int64                         `json:"max_token_header_size,omitempty"`
	MaxRequestDuration    *time.Duration                 `json:"max_request_duration,omitempty"`
	CustomResponseHeaders map[string]map[string][]string `json:"custom_response_headers,omitempty"`
}

type TelemetryConfig struct {
	PrometheusRetentionTime *time.Duration `json:"prometheus_retention_time,omitempty"`
}

type LoggingConfig struct {
	Level            *string        `json:"level,omitempty"`
	Format           *string        `json:"format,omitempty"`
	FilePath         *string        `json:"file_path,omitempty"`
	RotationDuration *time.Duration `json:"rotation_duration,omitempty"`
	RotationBytes    *int           `json:"rotation_bytes,omitempty"`
	MaxFiles         *int           `json:"max_files,omitempty"`
}

type CLI struct {
	ConfigPaths []string
	Overrides   Overrides
}

type Overrides struct {
	VaultAddress            *string
	VaultCACert             *string
	VaultCAPath             *string
	VaultClientCert         *string
	VaultClientKey          *string
	VaultTLSSkipVerify      *bool
	VaultTLSServerName      *string
	VaultNamespace          *string
	VaultMaxRetries         *int
	VaultMaxIdleConnections *int
	VaultDisableKeepAlives  *bool
	LogLevel                *string
	LogFormat               *string
	LogFilePath             *string
	LogRotateDuration       *time.Duration
	LogRotateBytes          *int
	LogRotateMaxFiles       *int
	ExitAfterAuth           *bool
}
