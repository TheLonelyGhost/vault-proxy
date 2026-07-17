package config

import (
	"os"
	"strconv"
	"strings"
)

func (c *Config) Merge(next *Config) {
	if next == nil {
		return
	}
	mergePtr(&c.PIDFile, next.PIDFile)
	mergePtr(&c.ExitAfterAuth, next.ExitAfterAuth)
	if next.DisableIdleConnections != nil {
		c.DisableIdleConnections = append([]string(nil), next.DisableIdleConnections...)
	}
	if next.DisableKeepAlives != nil {
		c.DisableKeepAlives = append([]string(nil), next.DisableKeepAlives...)
	}
	if next.Vault != nil {
		if c.Vault == nil {
			c.Vault = &VaultConfig{}
		}
		c.Vault.Merge(next.Vault)
	}
	if next.AutoAuth != nil {
		if c.AutoAuth == nil {
			c.AutoAuth = &AutoAuthConfig{}
		}
		c.AutoAuth.Merge(next.AutoAuth)
	}
	if next.APIProxy != nil {
		if c.APIProxy == nil {
			c.APIProxy = &APIProxyConfig{}
		}
		c.APIProxy.Merge(next.APIProxy)
	}
	if next.Cache != nil {
		if c.Cache == nil {
			c.Cache = &CacheConfig{}
		}
		c.Cache.Merge(next.Cache)
	}
	if next.Telemetry != nil {
		if c.Telemetry == nil {
			c.Telemetry = &TelemetryConfig{}
		}
		c.Telemetry.Merge(next.Telemetry)
	}
	if next.Logging != nil {
		if c.Logging == nil {
			c.Logging = &LoggingConfig{}
		}
		c.Logging.Merge(next.Logging)
	}
	c.Listeners = append(c.Listeners, next.Listeners...)
}

func (v *VaultConfig) Merge(next *VaultConfig) {
	mergePtr(&v.Address, next.Address)
	mergePtr(&v.CACert, next.CACert)
	mergePtr(&v.CAPath, next.CAPath)
	mergePtr(&v.ClientCert, next.ClientCert)
	mergePtr(&v.ClientKey, next.ClientKey)
	mergePtr(&v.TLSSkipVerify, next.TLSSkipVerify)
	mergePtr(&v.TLSServerName, next.TLSServerName)
	mergePtr(&v.Namespace, next.Namespace)
	mergePtr(&v.MaxRetries, next.MaxRetries)
	mergePtr(&v.MaxIdleConnections, next.MaxIdleConnections)
	mergePtr(&v.DisableKeepAlives, next.DisableKeepAlives)
	mergePtr(&v.RetryWaitMin, next.RetryWaitMin)
	mergePtr(&v.RetryWaitMax, next.RetryWaitMax)
}

func (a *AutoAuthConfig) Merge(next *AutoAuthConfig) {
	mergePtr(&a.ExitOnErr, next.ExitOnErr)
	mergePtr(&a.EnableReauthOnNewCredentials, next.EnableReauthOnNewCredentials)
	a.Methods = append(a.Methods, next.Methods...)
	a.Sinks = append(a.Sinks, next.Sinks...)
}

func (a *APIProxyConfig) Merge(next *APIProxyConfig) {
	mergePtr(&a.UseAutoAuthToken, next.UseAutoAuthToken)
	mergePtr(&a.PrependConfiguredNamespace, next.PrependConfiguredNamespace)
	mergePtr(&a.RequireRequestHeaderDefault, next.RequireRequestHeaderDefault)
	mergePtr(&a.EnforceConsistency, next.EnforceConsistency)
	mergePtr(&a.WhenInconsistent, next.WhenInconsistent)
}

func (c *CacheConfig) Merge(next *CacheConfig) {
	mergePtr(&c.Enabled, next.Enabled)
	mergePtr(&c.DisableCachingDynamicSecrets, next.DisableCachingDynamicSecrets)
	mergePtr(&c.CacheStaticSecrets, next.CacheStaticSecrets)
	mergePtr(&c.PersistentType, next.PersistentType)
	mergePtr(&c.Path, next.Path)
	mergePtr(&c.KeepAfterImport, next.KeepAfterImport)
	mergePtr(&c.ExitOnErr, next.ExitOnErr)
	mergePtr(&c.ServiceAccountTokenFile, next.ServiceAccountTokenFile)
	mergePtr(&c.StaticSecretCapabilityRefreshInterval, next.StaticSecretCapabilityRefreshInterval)
	mergePtr(&c.StaticSecretCapabilityRefreshBehavior, next.StaticSecretCapabilityRefreshBehavior)
}

func (t *TelemetryConfig) Merge(next *TelemetryConfig) {
	mergePtr(&t.PrometheusRetentionTime, next.PrometheusRetentionTime)
}

func (l *LoggingConfig) Merge(next *LoggingConfig) {
	mergePtr(&l.Level, next.Level)
	mergePtr(&l.Format, next.Format)
	mergePtr(&l.FilePath, next.FilePath)
	mergePtr(&l.RotationDuration, next.RotationDuration)
	mergePtr(&l.RotationBytes, next.RotationBytes)
	mergePtr(&l.MaxFiles, next.MaxFiles)
}

func ApplyEnv(cfg *Config, lookup LookupEnv) {
	if cfg == nil {
		return
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if cfg.Vault == nil {
		cfg.Vault = &VaultConfig{}
	}
	if cfg.Logging == nil {
		cfg.Logging = &LoggingConfig{}
	}
	applyStringEnv(lookup, "VAULT_ADDR", &cfg.Vault.Address)
	applyStringEnv(lookup, "VAULT_CACERT", &cfg.Vault.CACert)
	applyStringEnv(lookup, "VAULT_CAPATH", &cfg.Vault.CAPath)
	applyStringEnv(lookup, "VAULT_CLIENT_CERT", &cfg.Vault.ClientCert)
	applyStringEnv(lookup, "VAULT_CLIENT_KEY", &cfg.Vault.ClientKey)
	applyBoolEnv(lookup, "VAULT_SKIP_VERIFY", &cfg.Vault.TLSSkipVerify)
	applyStringEnv(lookup, "VAULT_TLS_SERVER_NAME", &cfg.Vault.TLSServerName)
	applyStringEnv(lookup, "VAULT_NAMESPACE", &cfg.Vault.Namespace)
	applyIntEnv(lookup, "VAULT_MAX_RETRIES", &cfg.Vault.MaxRetries)
	applyIntEnv(lookup, "VAULT_MAX_IDLE_CONNECTIONS", &cfg.Vault.MaxIdleConnections)
	applyBoolEnv(lookup, "VAULT_DISABLE_KEEP_ALIVES", &cfg.Vault.DisableKeepAlives)
	applyStringEnv(lookup, "VAULT_LOG_LEVEL", &cfg.Logging.Level)
	applyStringEnv(lookup, "VAULT_LOG_FORMAT", &cfg.Logging.Format)
	if value, ok := lookup("VAULT_PROXY_DISABLE_IDLE_CONNECTIONS"); ok {
		cfg.DisableIdleConnections = splitEnvList(value)
	}
	if value, ok := lookup("VAULT_PROXY_DISABLE_KEEP_ALIVES"); ok {
		cfg.DisableKeepAlives = splitEnvList(value)
	}
}

func ApplyOverrides(cfg *Config, overrides Overrides) {
	if cfg.Vault == nil {
		cfg.Vault = &VaultConfig{}
	}
	if cfg.Logging == nil {
		cfg.Logging = &LoggingConfig{}
	}
	mergePtr(&cfg.Vault.Address, overrides.VaultAddress)
	mergePtr(&cfg.Vault.CACert, overrides.VaultCACert)
	mergePtr(&cfg.Vault.CAPath, overrides.VaultCAPath)
	mergePtr(&cfg.Vault.ClientCert, overrides.VaultClientCert)
	mergePtr(&cfg.Vault.ClientKey, overrides.VaultClientKey)
	mergePtr(&cfg.Vault.TLSSkipVerify, overrides.VaultTLSSkipVerify)
	mergePtr(&cfg.Vault.TLSServerName, overrides.VaultTLSServerName)
	mergePtr(&cfg.Vault.Namespace, overrides.VaultNamespace)
	mergePtr(&cfg.Vault.MaxRetries, overrides.VaultMaxRetries)
	mergePtr(&cfg.Vault.MaxIdleConnections, overrides.VaultMaxIdleConnections)
	mergePtr(&cfg.Vault.DisableKeepAlives, overrides.VaultDisableKeepAlives)
	mergePtr(&cfg.Logging.Level, overrides.LogLevel)
	mergePtr(&cfg.Logging.Format, overrides.LogFormat)
	mergePtr(&cfg.Logging.FilePath, overrides.LogFilePath)
	mergePtr(&cfg.Logging.RotationDuration, overrides.LogRotateDuration)
	mergePtr(&cfg.Logging.RotationBytes, overrides.LogRotateBytes)
	mergePtr(&cfg.Logging.MaxFiles, overrides.LogRotateMaxFiles)
	mergePtr(&cfg.ExitAfterAuth, overrides.ExitAfterAuth)
}

func splitEnvList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func applyStringEnv(lookup LookupEnv, name string, target **string) {
	if value, ok := lookup(name); ok {
		*target = &value
	}
}

func applyBoolEnv(lookup LookupEnv, name string, target **bool) {
	value, ok := lookup(name)
	if !ok {
		return
	}
	parsed, err := strconv.ParseBool(value)
	if err == nil {
		*target = &parsed
	}
}

func applyIntEnv(lookup LookupEnv, name string, target **int) {
	value, ok := lookup(name)
	if !ok {
		return
	}
	parsed, err := strconv.Atoi(value)
	if err == nil {
		*target = &parsed
	}
}

func mergePtr[T any](target **T, source *T) {
	if source != nil {
		*target = source
	}
}
