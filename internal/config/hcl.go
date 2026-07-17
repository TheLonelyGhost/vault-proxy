package config

import (
	"fmt"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/gocty"
)

func loadHCLFile(path string) (*Config, error) {
	parser := hclparse.NewParser()
	file, diags := parser.ParseHCLFile(path)
	if diags.HasErrors() {
		return nil, fmt.Errorf("parse HCL config %q: %s", path, diags.Error())
	}
	if file == nil || file.Body == nil {
		return nil, fmt.Errorf("parse HCL config %q: empty file", path)
	}

	content, err := bodyContent(file.Body, rootSchema())
	if err != nil {
		return nil, fmt.Errorf("decode HCL config %q: %w", path, err)
	}

	cfg := &Config{}
	if err := assignRootAttrs(cfg, content.Attributes); err != nil {
		return nil, fmt.Errorf("decode HCL config %q: %w", path, err)
	}
	for _, block := range content.Blocks {
		switch block.Type {
		case "vault":
			vault, err := decodeVault(block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode vault block in %q: %w", path, err)
			}
			cfg.Vault = vault
		case "auto_auth":
			autoAuth, err := decodeAutoAuth(block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode auto_auth block in %q: %w", path, err)
			}
			cfg.AutoAuth = autoAuth
		case "api_proxy":
			apiProxy, err := decodeAPIProxy(block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode api_proxy block in %q: %w", path, err)
			}
			cfg.APIProxy = apiProxy
		case "cache":
			cache, err := decodeCache(block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode cache block in %q: %w", path, err)
			}
			cfg.Cache = cache
		case "listener":
			listener, err := decodeListener(block.Labels[0], block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode listener block in %q: %w", path, err)
			}
			cfg.Listeners = append(cfg.Listeners, *listener)
		case "telemetry":
			telemetry, err := decodeTelemetry(block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode telemetry block in %q: %w", path, err)
			}
			cfg.Telemetry = telemetry
		case "logging":
			logging, err := decodeLogging(block.Body)
			if err != nil {
				return nil, fmt.Errorf("decode logging block in %q: %w", path, err)
			}
			cfg.Logging = logging
		}
	}
	return cfg, nil
}

func rootSchema() *hcl.BodySchema {
	return &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{
			{Name: "pid_file"},
			{Name: "exit_after_auth"},
			{Name: "disable_idle_connections"},
			{Name: "disable_keep_alives"},
			{Name: "log_level"},
			{Name: "log_format"},
			{Name: "log_file"},
			{Name: "log_rotate_duration"},
			{Name: "log_rotate_bytes"},
			{Name: "log_rotate_max_files"},
		},
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "vault"},
			{Type: "auto_auth"},
			{Type: "api_proxy"},
			{Type: "cache"},
			{Type: "listener", LabelNames: []string{"type"}},
			{Type: "telemetry"},
			{Type: "logging"},
		},
	}
}

func assignRootAttrs(cfg *Config, attrs hcl.Attributes) error {
	var err error
	if cfg.Logging == nil {
		cfg.Logging = &LoggingConfig{}
	}
	if cfg.PIDFile, err = optionalString(attrs, "pid_file"); err != nil {
		return err
	}
	if cfg.ExitAfterAuth, err = optionalBool(attrs, "exit_after_auth"); err != nil {
		return err
	}
	if cfg.DisableIdleConnections, err = optionalStringList(attrs, "disable_idle_connections"); err != nil {
		return err
	}
	if cfg.DisableKeepAlives, err = optionalStringList(attrs, "disable_keep_alives"); err != nil {
		return err
	}
	if cfg.Logging.Level, err = optionalString(attrs, "log_level"); err != nil {
		return err
	}
	if cfg.Logging.Format, err = optionalString(attrs, "log_format"); err != nil {
		return err
	}
	if cfg.Logging.FilePath, err = optionalString(attrs, "log_file"); err != nil {
		return err
	}
	if cfg.Logging.RotationDuration, err = optionalDuration(attrs, "log_rotate_duration"); err != nil {
		return err
	}
	if cfg.Logging.RotationBytes, err = optionalInt(attrs, "log_rotate_bytes"); err != nil {
		return err
	}
	if cfg.Logging.MaxFiles, err = optionalInt(attrs, "log_rotate_max_files"); err != nil {
		return err
	}
	if cfg.Logging.isZero() {
		cfg.Logging = nil
	}
	return nil
}

func decodeVault(body hcl.Body) (*VaultConfig, error) {
	content, err := bodyContent(body, &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "address"}, {Name: "ca_cert"}, {Name: "ca_path"}, {Name: "client_cert"}, {Name: "client_key"}, {Name: "tls_skip_verify"}, {Name: "tls_server_name"}, {Name: "namespace"}, {Name: "max_retries"}, {Name: "max_idle_connections"}, {Name: "disable_keep_alives"}, {Name: "retry_wait_min"}, {Name: "retry_wait_max"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "retry"}},
	})
	if err != nil {
		return nil, fmt.Errorf("unsupported vault item: %w", err)
	}
	attrs := content.Attributes
	var cfg VaultConfig
	if cfg.Address, err = optionalString(attrs, "address"); err != nil {
		return nil, err
	}
	if cfg.CACert, err = optionalString(attrs, "ca_cert"); err != nil {
		return nil, err
	}
	if cfg.CAPath, err = optionalString(attrs, "ca_path"); err != nil {
		return nil, err
	}
	if cfg.ClientCert, err = optionalString(attrs, "client_cert"); err != nil {
		return nil, err
	}
	if cfg.ClientKey, err = optionalString(attrs, "client_key"); err != nil {
		return nil, err
	}
	if cfg.TLSSkipVerify, err = optionalBool(attrs, "tls_skip_verify"); err != nil {
		return nil, err
	}
	if cfg.TLSServerName, err = optionalString(attrs, "tls_server_name"); err != nil {
		return nil, err
	}
	if cfg.Namespace, err = optionalString(attrs, "namespace"); err != nil {
		return nil, err
	}
	if cfg.MaxRetries, err = optionalInt(attrs, "max_retries"); err != nil {
		return nil, err
	}
	if cfg.MaxIdleConnections, err = optionalInt(attrs, "max_idle_connections"); err != nil {
		return nil, err
	}
	if cfg.DisableKeepAlives, err = optionalBool(attrs, "disable_keep_alives"); err != nil {
		return nil, err
	}
	if cfg.RetryWaitMin, err = optionalDuration(attrs, "retry_wait_min"); err != nil {
		return nil, err
	}
	if cfg.RetryWaitMax, err = optionalDuration(attrs, "retry_wait_max"); err != nil {
		return nil, err
	}
	for _, block := range content.Blocks {
		if block.Type != "retry" {
			continue
		}
		retryAttrs, err := contentAttrs(block.Body, []string{"num_retries"})
		if err != nil {
			return nil, err
		}
		if cfg.MaxRetries, err = optionalInt(retryAttrs, "num_retries"); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

func decodeAutoAuth(body hcl.Body) (*AutoAuthConfig, error) {
	syntax, ok := body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("auto_auth body must be HCL syntax")
	}
	attrs := syntaxAttrs(syntax.Attributes)
	var cfg AutoAuthConfig
	var err error
	if cfg.ExitOnErr, err = optionalBool(attrs, "exit_on_err"); err != nil {
		return nil, err
	}
	if cfg.EnableReauthOnNewCredentials, err = optionalBool(attrs, "enable_reauth_on_new_credentials"); err != nil {
		return nil, err
	}
	for _, syntaxBlock := range syntax.Blocks {
		block := syntaxBlock.AsHCLBlock()
		if block == nil {
			return nil, fmt.Errorf("unsupported auto_auth block")
		}
		switch block.Type {
		case "method":
			method, err := decodeAuthMethod(block)
			if err != nil {
				return nil, err
			}
			cfg.Methods = append(cfg.Methods, method)
		case "sink":
			sink, err := decodeSink(block)
			if err != nil {
				return nil, err
			}
			cfg.Sinks = append(cfg.Sinks, sink)
		case "sinks":
			sinks, err := decodeSinks(block.Body)
			if err != nil {
				return nil, err
			}
			cfg.Sinks = append(cfg.Sinks, sinks...)
		}
	}
	return &cfg, nil
}

func decodeAuthMethod(block *hcl.Block) (AuthMethodConfig, error) {
	if block == nil || block.Body == nil {
		return AuthMethodConfig{}, fmt.Errorf("method body is required")
	}
	attrs, diags := block.Body.JustAttributes()
	if diags.HasErrors() {
		return AuthMethodConfig{}, fmt.Errorf("unsupported method item: %s", diags.Error())
	}
	methodType := ""
	if len(block.Labels) > 0 {
		methodType = block.Labels[0]
	} else if value, err := optionalString(attrs, "type"); err != nil {
		return AuthMethodConfig{}, err
	} else if value != nil {
		methodType = *value
	}
	if methodType == "" {
		return AuthMethodConfig{}, fmt.Errorf("method type is required")
	}
	opts, err := decodeConfigBackedOptions(attrs, []string{"type"})
	if err != nil {
		return AuthMethodConfig{}, err
	}
	return AuthMethodConfig{Type: methodType, Options: opts}, nil
}

func decodeSinks(body hcl.Body) ([]SinkConfig, error) {
	syntax, ok := body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("sinks body must be HCL syntax")
	}
	out := make([]SinkConfig, 0, len(syntax.Blocks))
	for _, syntaxBlock := range syntax.Blocks {
		block := syntaxBlock.AsHCLBlock()
		if block == nil {
			return nil, fmt.Errorf("unsupported sinks block")
		}
		if block.Type != "sink" {
			return nil, fmt.Errorf("unsupported sinks block %q", block.Type)
		}
		sink, err := decodeSink(block)
		if err != nil {
			return nil, err
		}
		out = append(out, sink)
	}
	return out, nil
}

func decodeSink(block *hcl.Block) (SinkConfig, error) {
	if block == nil || block.Body == nil {
		return SinkConfig{}, fmt.Errorf("sink body is required")
	}
	attrs, diags := block.Body.JustAttributes()
	if diags.HasErrors() {
		return SinkConfig{}, fmt.Errorf("unsupported sink item: %s", diags.Error())
	}
	sinkType := ""
	if len(block.Labels) > 0 {
		sinkType = block.Labels[0]
	} else if value, err := optionalString(attrs, "type"); err != nil {
		return SinkConfig{}, err
	} else if value != nil {
		sinkType = *value
	}
	if sinkType == "" {
		return SinkConfig{}, fmt.Errorf("sink type is required")
	}
	opts, err := decodeConfigBackedOptions(attrs, []string{"type"})
	if err != nil {
		return SinkConfig{}, err
	}
	return SinkConfig{Type: sinkType, Options: opts}, nil
}

func decodeAPIProxy(body hcl.Body) (*APIProxyConfig, error) {
	attrs, err := contentAttrs(body, []string{"use_auto_auth_token", "prepend_configured_namespace", "require_request_header", "enforce_consistency", "when_inconsistent"})
	if err != nil {
		return nil, err
	}
	var cfg APIProxyConfig
	if cfg.UseAutoAuthToken, err = optionalTokenMode(attrs, "use_auto_auth_token"); err != nil {
		return nil, err
	}
	if cfg.PrependConfiguredNamespace, err = optionalBool(attrs, "prepend_configured_namespace"); err != nil {
		return nil, err
	}
	if cfg.RequireRequestHeaderDefault, err = optionalBool(attrs, "require_request_header"); err != nil {
		return nil, err
	}
	if cfg.EnforceConsistency, err = optionalString(attrs, "enforce_consistency"); err != nil {
		return nil, err
	}
	if cfg.WhenInconsistent, err = optionalString(attrs, "when_inconsistent"); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func decodeCache(body hcl.Body) (*CacheConfig, error) {
	content, err := bodyContent(body, &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "enabled"}, {Name: "disable_caching_dynamic_secrets"}, {Name: "cache_static_secrets"}, {Name: "persistent_type"}, {Name: "path"}, {Name: "keep_after_import"}, {Name: "exit_on_err"}, {Name: "service_account_token_file"}, {Name: "static_secret_token_capability_refresh_interval"}, {Name: "static_secret_token_capability_refresh_behavior"}, {Name: "persist"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "persist", LabelNames: []string{"type"}}},
	})
	if err != nil {
		return nil, fmt.Errorf("unsupported cache item: %w", err)
	}
	attrs := content.Attributes
	var cfg CacheConfig
	if cfg.Enabled, err = optionalBool(attrs, "enabled"); err != nil {
		return nil, err
	}
	if cfg.DisableCachingDynamicSecrets, err = optionalBool(attrs, "disable_caching_dynamic_secrets"); err != nil {
		return nil, err
	}
	if cfg.CacheStaticSecrets, err = optionalBool(attrs, "cache_static_secrets"); err != nil {
		return nil, err
	}
	if cfg.PersistentType, err = optionalString(attrs, "persistent_type"); err != nil {
		return nil, err
	}
	if cfg.Path, err = optionalString(attrs, "path"); err != nil {
		return nil, err
	}
	if cfg.KeepAfterImport, err = optionalBool(attrs, "keep_after_import"); err != nil {
		return nil, err
	}
	if cfg.ExitOnErr, err = optionalBool(attrs, "exit_on_err"); err != nil {
		return nil, err
	}
	if cfg.ServiceAccountTokenFile, err = optionalString(attrs, "service_account_token_file"); err != nil {
		return nil, err
	}
	if cfg.StaticSecretCapabilityRefreshInterval, err = optionalDuration(attrs, "static_secret_token_capability_refresh_interval"); err != nil {
		return nil, err
	}
	if cfg.StaticSecretCapabilityRefreshBehavior, err = optionalString(attrs, "static_secret_token_capability_refresh_behavior"); err != nil {
		return nil, err
	}
	if persist, err := optionalObject(attrs, "persist"); err != nil {
		return nil, err
	} else if persist != nil {
		applyPersistOptions(&cfg, persist)
	}
	for _, block := range content.Blocks {
		if block.Type != "persist" {
			continue
		}
		attrs, err := contentAttrs(block.Body, []string{"type", "path", "keep_after_import", "exit_on_err", "service_account_token_file"})
		if err != nil {
			return nil, err
		}
		if len(block.Labels) > 0 {
			cfg.PersistentType = ptr(block.Labels[0])
		} else if cfg.PersistentType, err = optionalString(attrs, "type"); err != nil {
			return nil, err
		}
		if cfg.Path, err = optionalString(attrs, "path"); err != nil {
			return nil, err
		}
		if cfg.KeepAfterImport, err = optionalBool(attrs, "keep_after_import"); err != nil {
			return nil, err
		}
		if cfg.ExitOnErr, err = optionalBool(attrs, "exit_on_err"); err != nil {
			return nil, err
		}
		if cfg.ServiceAccountTokenFile, err = optionalString(attrs, "service_account_token_file"); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

func decodeListener(listenerType string, body hcl.Body) (*ListenerConfig, error) {
	content, err := bodyContent(body, &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "address"}, {Name: "socket_path"}, {Name: "tls_disable"}, {Name: "tls_cert_file"}, {Name: "tls_key_file"}, {Name: "tls_min_version"}, {Name: "tls_max_version"}, {Name: "tls_cipher_suites"}, {Name: "tls_client_ca_file"}, {Name: "tls_require_and_verify_client_cert"}, {Name: "tls_disable_client_certs"}, {Name: "role"}, {Name: "require_request_header"}, {Name: "enable_quit"}, {Name: "read_timeout"}, {Name: "write_timeout"}, {Name: "http_read_timeout"}, {Name: "http_write_timeout"}, {Name: "http_read_header_timeout"}, {Name: "http_idle_timeout"}, {Name: "max_request_size"}, {Name: "max_token_header_size"}, {Name: "max_request_duration"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "proxy_api"}, {Type: "agent_api"}, {Type: "custom_response_headers"}},
	})
	if err != nil {
		return nil, fmt.Errorf("unsupported listener item: %w", err)
	}
	attrs := content.Attributes
	cfg := ListenerConfig{Type: listenerType}
	if cfg.Address, err = optionalString(attrs, "address"); err != nil {
		return nil, err
	}
	if cfg.SocketPath, err = optionalString(attrs, "socket_path"); err != nil {
		return nil, err
	}
	if cfg.TLSDisable, err = optionalBool(attrs, "tls_disable"); err != nil {
		return nil, err
	}
	if cfg.TLSCertFile, err = optionalString(attrs, "tls_cert_file"); err != nil {
		return nil, err
	}
	if cfg.TLSKeyFile, err = optionalString(attrs, "tls_key_file"); err != nil {
		return nil, err
	}
	if cfg.TLSMinVersion, err = optionalString(attrs, "tls_min_version"); err != nil {
		return nil, err
	}
	if cfg.TLSMaxVersion, err = optionalString(attrs, "tls_max_version"); err != nil {
		return nil, err
	}
	if cfg.TLSCipherSuites, err = optionalString(attrs, "tls_cipher_suites"); err != nil {
		return nil, err
	}
	if cfg.TLSClientCAFile, err = optionalString(attrs, "tls_client_ca_file"); err != nil {
		return nil, err
	}
	if cfg.TLSRequireClientCert, err = optionalBool(attrs, "tls_require_and_verify_client_cert"); err != nil {
		return nil, err
	}
	if cfg.TLSDisableClientCert, err = optionalBool(attrs, "tls_disable_client_certs"); err != nil {
		return nil, err
	}
	if cfg.Role, err = optionalString(attrs, "role"); err != nil {
		return nil, err
	}
	if cfg.RequireRequestHeader, err = optionalBool(attrs, "require_request_header"); err != nil {
		return nil, err
	}
	if cfg.EnableQuit, err = optionalBool(attrs, "enable_quit"); err != nil {
		return nil, err
	}
	if cfg.ReadTimeout, err = optionalDuration(attrs, "read_timeout"); err != nil {
		return nil, err
	}
	if cfg.ReadTimeout == nil {
		if cfg.ReadTimeout, err = optionalDuration(attrs, "http_read_timeout"); err != nil {
			return nil, err
		}
	}
	if cfg.ReadHeaderTimeout, err = optionalDuration(attrs, "http_read_header_timeout"); err != nil {
		return nil, err
	}
	if cfg.IdleTimeout, err = optionalDuration(attrs, "http_idle_timeout"); err != nil {
		return nil, err
	}
	if cfg.WriteTimeout, err = optionalDuration(attrs, "write_timeout"); err != nil {
		return nil, err
	}
	if cfg.WriteTimeout == nil {
		if cfg.WriteTimeout, err = optionalDuration(attrs, "http_write_timeout"); err != nil {
			return nil, err
		}
	}
	if cfg.MaxRequestSize, err = optionalInt64(attrs, "max_request_size"); err != nil {
		return nil, err
	}
	if cfg.MaxTokenHeaderSize, err = optionalInt64(attrs, "max_token_header_size"); err != nil {
		return nil, err
	}
	if cfg.MaxRequestDuration, err = optionalDuration(attrs, "max_request_duration"); err != nil {
		return nil, err
	}
	for _, block := range content.Blocks {
		if block.Type == "custom_response_headers" {
			headers, err := decodeCustomResponseHeaders(block.Body)
			if err != nil {
				return nil, err
			}
			cfg.CustomResponseHeaders = headers
			continue
		}
		attrs, err := contentAttrs(block.Body, []string{"enable_quit"})
		if err != nil {
			return nil, err
		}
		if cfg.EnableQuit, err = optionalBool(attrs, "enable_quit"); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

func decodeCustomResponseHeaders(body hcl.Body) (map[string]map[string][]string, error) {
	attrs, diags := body.JustAttributes()
	if diags.HasErrors() {
		return nil, fmt.Errorf("unsupported custom_response_headers item: %s", diags.Error())
	}
	out := map[string]map[string][]string{}
	for name, attr := range attrs {
		value, err := attr.Expr.Value(nil)
		if err != nil {
			return nil, err
		}
		object := ctyToAny(value)
		mapped, ok := object.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("custom_response_headers.%s must be an object", name)
		}
		out[name] = map[string][]string{}
		for headerName, rawValues := range mapped {
			switch values := rawValues.(type) {
			case []any:
				for _, raw := range values {
					out[name][headerName] = append(out[name][headerName], fmt.Sprint(raw))
				}
			case string:
				out[name][headerName] = []string{values}
			default:
				return nil, fmt.Errorf("custom_response_headers.%s.%s must be string list", name, headerName)
			}
		}
	}
	return out, nil
}

func decodeTelemetry(body hcl.Body) (*TelemetryConfig, error) {
	attrs, err := contentAttrs(body, []string{"prometheus_retention_time"})
	if err != nil {
		return nil, err
	}
	var cfg TelemetryConfig
	if cfg.PrometheusRetentionTime, err = optionalDuration(attrs, "prometheus_retention_time"); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func decodeLogging(body hcl.Body) (*LoggingConfig, error) {
	attrs, err := contentAttrs(body, []string{"level", "format", "file_path", "rotation_duration", "rotation_bytes", "max_files"})
	if err != nil {
		return nil, err
	}
	var cfg LoggingConfig
	if cfg.Level, err = optionalString(attrs, "level"); err != nil {
		return nil, err
	}
	if cfg.Format, err = optionalString(attrs, "format"); err != nil {
		return nil, err
	}
	if cfg.FilePath, err = optionalString(attrs, "file_path"); err != nil {
		return nil, err
	}
	if cfg.RotationDuration, err = optionalDuration(attrs, "rotation_duration"); err != nil {
		return nil, err
	}
	if cfg.RotationBytes, err = optionalInt(attrs, "rotation_bytes"); err != nil {
		return nil, err
	}
	if cfg.MaxFiles, err = optionalInt(attrs, "max_files"); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func contentAttrs(body hcl.Body, names []string) (hcl.Attributes, error) {
	schema := &hcl.BodySchema{Attributes: make([]hcl.AttributeSchema, 0, len(names))}
	for _, name := range names {
		schema.Attributes = append(schema.Attributes, hcl.AttributeSchema{Name: name})
	}
	content, err := bodyContent(body, schema)
	if err != nil {
		return nil, err
	}
	return content.Attributes, nil
}

func bodyContent(body hcl.Body, schema *hcl.BodySchema) (*hcl.BodyContent, error) {
	if body == nil {
		return nil, fmt.Errorf("body is required")
	}
	content, diags := body.Content(schema)
	if diags.HasErrors() {
		return nil, fmt.Errorf("unsupported item: %s", diags.Error())
	}
	if content == nil {
		return nil, fmt.Errorf("content is required")
	}
	return content, nil
}

func syntaxAttrs(attrs hclsyntax.Attributes) hcl.Attributes {
	out := make(hcl.Attributes, len(attrs))
	for name, attr := range attrs {
		out[name] = attr.AsHCLAttribute()
	}
	return out
}

func decodeConfigBackedOptions(attrs hcl.Attributes, exclude []string) (map[string]any, error) {
	options := map[string]any{}
	if nested, err := optionalObject(attrs, "config"); err != nil {
		return nil, err
	} else {
		for key, value := range nested {
			options[key] = value
		}
	}
	excluded := map[string]struct{}{"config": {}}
	for _, name := range exclude {
		excluded[name] = struct{}{}
	}
	for name, attr := range attrs {
		if _, ok := excluded[name]; ok {
			continue
		}
		value, err := attr.Expr.Value(nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		options[name] = ctyToAny(value)
	}
	return options, nil
}

func applyPersistOptions(cfg *CacheConfig, options map[string]any) {
	if value := stringFromAny(options["type"]); value != "" {
		cfg.PersistentType = ptr(value)
	}
	if value := stringFromAny(options["path"]); value != "" {
		cfg.Path = ptr(value)
	}
	if value, ok := boolFromAny(options["keep_after_import"]); ok {
		cfg.KeepAfterImport = ptr(value)
	}
	if value, ok := boolFromAny(options["exit_on_err"]); ok {
		cfg.ExitOnErr = ptr(value)
	}
	if value := stringFromAny(options["service_account_token_file"]); value != "" {
		cfg.ServiceAccountTokenFile = ptr(value)
	}
}

func optionalString(attrs hcl.Attributes, name string) (*string, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	var out string
	if err := gocty.FromCtyValue(value, &out); err != nil {
		return nil, fmt.Errorf("%s must be a string: %w", name, err)
	}
	return &out, nil
}

func optionalStringList(attrs hcl.Attributes, name string) ([]string, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	if value.Type() == cty.String {
		return []string{value.AsString()}, nil
	}
	if !value.CanIterateElements() {
		return nil, fmt.Errorf("%s must be a string array", name)
	}
	out := []string{}
	it := value.ElementIterator()
	for it.Next() {
		_, element := it.Element()
		if element.Type() != cty.String {
			return nil, fmt.Errorf("%s must be a string array", name)
		}
		out = append(out, element.AsString())
	}
	return out, nil
}

func optionalObject(attrs hcl.Attributes, name string) (map[string]any, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	if !value.CanIterateElements() {
		return nil, fmt.Errorf("%s must be an object", name)
	}
	out := map[string]any{}
	it := value.ElementIterator()
	for it.Next() {
		key, element := it.Element()
		out[key.AsString()] = ctyToAny(element)
	}
	return out, nil
}

func optionalTokenMode(attrs hcl.Attributes, name string) (*string, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	if value.Type() == cty.Bool {
		if value.True() {
			return ptr("true"), nil
		}
		return ptr("false"), nil
	}
	var out string
	if err := gocty.FromCtyValue(value, &out); err != nil {
		return nil, fmt.Errorf("%s must be bool or string: %w", name, err)
	}
	return &out, nil
}

func optionalBool(attrs hcl.Attributes, name string) (*bool, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	var out bool
	if err := gocty.FromCtyValue(value, &out); err != nil {
		return nil, fmt.Errorf("%s must be a bool: %w", name, err)
	}
	return &out, nil
}

func optionalInt(attrs hcl.Attributes, name string) (*int, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	var out int
	if err := gocty.FromCtyValue(value, &out); err != nil {
		return nil, fmt.Errorf("%s must be an integer: %w", name, err)
	}
	return &out, nil
}

func optionalInt64(attrs hcl.Attributes, name string) (*int64, error) {
	value, ok, err := attrValue(attrs, name)
	if err != nil || !ok {
		return nil, err
	}
	var out int64
	if err := gocty.FromCtyValue(value, &out); err != nil {
		return nil, fmt.Errorf("%s must be an integer: %w", name, err)
	}
	return &out, nil
}

func optionalDuration(attrs hcl.Attributes, name string) (*time.Duration, error) {
	str, err := optionalString(attrs, name)
	if err != nil || str == nil {
		return nil, err
	}
	duration, err := time.ParseDuration(*str)
	if err != nil {
		return nil, fmt.Errorf("%s must be a duration string: %w", name, err)
	}
	return &duration, nil
}

func attrValue(attrs hcl.Attributes, name string) (cty.Value, bool, error) {
	attr, ok := attrs[name]
	if !ok {
		return cty.NilVal, false, nil
	}
	value, diags := attr.Expr.Value(nil)
	if diags.HasErrors() {
		return cty.NilVal, true, fmt.Errorf("%s: %s", name, diags.Error())
	}
	return value, true, nil
}

func ctyToAny(value cty.Value) any {
	if value.Type() == cty.Bool {
		return value.True()
	}
	if value.Type() == cty.String {
		return value.AsString()
	}
	if value.Type() == cty.Number {
		var out int
		if err := gocty.FromCtyValue(value, &out); err == nil {
			return out
		}
	}
	if value.CanIterateElements() {
		if value.Type().IsTupleType() || value.Type().IsListType() || value.Type().IsSetType() {
			out := []any{}
			it := value.ElementIterator()
			for it.Next() {
				_, element := it.Element()
				out = append(out, ctyToAny(element))
			}
			return out
		}
		out := map[string]any{}
		it := value.ElementIterator()
		for it.Next() {
			key, element := it.Element()
			out[key.AsString()] = ctyToAny(element)
		}
		return out
	}
	return value.GoString()
}

func stringFromAny(value any) string {
	if value == nil {
		return ""
	}
	if str, ok := value.(string); ok {
		return str
	}
	return fmt.Sprint(value)
}

func boolFromAny(value any) (bool, bool) {
	switch v := value.(type) {
	case bool:
		return v, true
	case string:
		if v == "true" {
			return true, true
		}
		if v == "false" {
			return false, true
		}
	}
	return false, false
}

func (l *LoggingConfig) isZero() bool {
	return l.Level == nil && l.Format == nil && l.FilePath == nil && l.RotationDuration == nil && l.RotationBytes == nil && l.MaxFiles == nil
}
