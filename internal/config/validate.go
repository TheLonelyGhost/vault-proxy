package config

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

func (c *Config) Validate() error {
	var errs []error
	if c.Vault == nil || c.Vault.Address == nil || strings.TrimSpace(*c.Vault.Address) == "" {
		errs = append(errs, errors.New("vault.address is required"))
	}
	if c.Vault != nil {
		if c.Vault.ClientCert != nil && c.Vault.ClientKey == nil {
			errs = append(errs, errors.New("vault.client_key is required when vault.client_cert is set"))
		}
		if c.Vault.ClientKey != nil && c.Vault.ClientCert == nil {
			errs = append(errs, errors.New("vault.client_cert is required when vault.client_key is set"))
		}
		if c.Vault.MaxIdleConnections != nil && *c.Vault.MaxIdleConnections < 0 {
			errs = append(errs, errors.New("vault.max_idle_connections must be >= 0"))
		}
	}
	if c.APIProxy != nil && c.APIProxy.UseAutoAuthToken != nil {
		switch *c.APIProxy.UseAutoAuthToken {
		case "false", "true", "force":
		default:
			errs = append(errs, fmt.Errorf("api_proxy.use_auto_auth_token must be false, true, or force"))
		}
	}
	if c.APIProxy != nil && c.APIProxy.EnforceConsistency != nil {
		switch *c.APIProxy.EnforceConsistency {
		case "always", "never":
		default:
			errs = append(errs, errors.New("api_proxy.enforce_consistency must be always or never"))
		}
	}
	if c.APIProxy != nil && c.APIProxy.WhenInconsistent != nil {
		switch *c.APIProxy.WhenInconsistent {
		case "fail", "retry", "forward":
		default:
			errs = append(errs, errors.New("api_proxy.when_inconsistent must be fail, retry, or forward"))
		}
	}
	if c.Cache != nil && c.Cache.StaticSecretCapabilityRefreshBehavior != nil {
		switch *c.Cache.StaticSecretCapabilityRefreshBehavior {
		case "optimistic", "pessimistic":
		default:
			errs = append(errs, errors.New("cache.static_secret_token_capability_refresh_behavior must be optimistic or pessimistic"))
		}
	}
	for i, listener := range c.Listeners {
		if listener.Type != "tcp" && listener.Type != "unix" {
			errs = append(errs, fmt.Errorf("listener[%d].type must be tcp or unix", i))
		}
		if listener.Type == "unix" && listener.SocketPath == nil && listener.Address == nil {
			errs = append(errs, fmt.Errorf("listener[%d].socket_path or address is required for unix listeners", i))
		}
		if listener.Role != nil && *listener.Role != "default" && *listener.Role != "metrics_only" {
			errs = append(errs, fmt.Errorf("listener[%d].role must be default or metrics_only", i))
		}
		if listener.TLSCertFile != nil && listener.TLSKeyFile == nil {
			errs = append(errs, fmt.Errorf("listener[%d].tls_key_file is required when tls_cert_file is set", i))
		}
		if listener.TLSKeyFile != nil && listener.TLSCertFile == nil {
			errs = append(errs, fmt.Errorf("listener[%d].tls_cert_file is required when tls_key_file is set", i))
		}
		if listener.TLSRequireClientCert != nil && *listener.TLSRequireClientCert && listener.TLSDisableClientCert != nil && *listener.TLSDisableClientCert {
			errs = append(errs, fmt.Errorf("listener[%d].tls_require_and_verify_client_cert and tls_disable_client_certs are mutually exclusive", i))
		}
		if listener.TLSMinVersion != nil && !validTLSVersion(*listener.TLSMinVersion) {
			errs = append(errs, fmt.Errorf("listener[%d].tls_min_version must be tls10, tls11, tls12, or tls13", i))
		}
		if listener.TLSMaxVersion != nil && !validTLSVersion(*listener.TLSMaxVersion) {
			errs = append(errs, fmt.Errorf("listener[%d].tls_max_version must be tls10, tls11, tls12, or tls13", i))
		}
		if listener.MaxRequestSize != nil && *listener.MaxRequestSize < 0 {
			errs = append(errs, fmt.Errorf("listener[%d].max_request_size must be >= 0", i))
		}
		if listener.MaxTokenHeaderSize != nil && *listener.MaxTokenHeaderSize < 0 {
			errs = append(errs, fmt.Errorf("listener[%d].max_token_header_size must be >= 0", i))
		}
		for status, headers := range listener.CustomResponseHeaders {
			for name := range headers {
				if strings.HasPrefix(http.CanonicalHeaderKey(name), "X-Vault-") {
					errs = append(errs, fmt.Errorf("listener[%d].custom_response_headers[%s] cannot set X-Vault-* headers", i, status))
				}
			}
		}
	}
	if c.Logging != nil {
		if c.Logging.Level != nil && !validLogLevel(*c.Logging.Level) {
			errs = append(errs, errors.New("logging.level must be trace, debug, info, warn, or error"))
		}
		if c.Logging.Format != nil && *c.Logging.Format != "standard" && *c.Logging.Format != "json" {
			errs = append(errs, errors.New("logging.format must be standard or json"))
		}
		if c.Logging.RotationBytes != nil && *c.Logging.RotationBytes < 0 {
			errs = append(errs, errors.New("logging.rotation_bytes must be >= 0"))
		}
		if c.Logging.MaxFiles != nil && *c.Logging.MaxFiles < 0 {
			errs = append(errs, errors.New("logging.max_files must be >= 0"))
		}
	}
	return errors.Join(errs...)
}

func validTLSVersion(version string) bool {
	switch version {
	case "tls10", "tls11", "tls12", "tls13":
		return true
	default:
		return false
	}
}

func validLogLevel(level string) bool {
	switch level {
	case "trace", "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}
