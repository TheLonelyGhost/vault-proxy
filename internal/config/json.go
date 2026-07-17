package config

import (
	"encoding/json"
	"fmt"
)

func (a *AutoAuthConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		ExitOnErr                    *bool              `json:"exit_on_err"`
		EnableReauthOnNewCredentials *bool              `json:"enable_reauth_on_new_credentials"`
		Methods                      []AuthMethodConfig `json:"method"`
		Sink                         []SinkConfig       `json:"sink"`
		Sinks                        []struct {
			Sink SinkConfig `json:"sink"`
		} `json:"sinks"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	a.ExitOnErr = raw.ExitOnErr
	a.EnableReauthOnNewCredentials = raw.EnableReauthOnNewCredentials
	a.Methods = raw.Methods
	a.Sinks = append(a.Sinks, raw.Sink...)
	for _, wrapped := range raw.Sinks {
		a.Sinks = append(a.Sinks, wrapped.Sink)
	}
	return nil
}

func (a *AuthMethodConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		Type    string         `json:"type"`
		Config  map[string]any `json:"config"`
		Options map[string]any `json:"options"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	a.Type = raw.Type
	a.Options = raw.Config
	if a.Options == nil {
		a.Options = raw.Options
	}
	return nil
}

func (s *SinkConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		Type    string         `json:"type"`
		Config  map[string]any `json:"config"`
		Options map[string]any `json:"options"`
		WrapTTL string         `json:"wrap_ttl"`
		DHType  string         `json:"dh_type"`
		DHPath  string         `json:"dh_path"`
		Derive  *bool          `json:"derive_key"`
		AAD     string         `json:"aad"`
		AADEnv  string         `json:"aad_env_var"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.Type = raw.Type
	s.Options = raw.Config
	if s.Options == nil {
		s.Options = raw.Options
	}
	if s.Options == nil {
		s.Options = map[string]any{}
	}
	putString(s.Options, "wrap_ttl", raw.WrapTTL)
	putString(s.Options, "dh_type", raw.DHType)
	putString(s.Options, "dh_path", raw.DHPath)
	putString(s.Options, "aad", raw.AAD)
	putString(s.Options, "aad_env_var", raw.AADEnv)
	if raw.Derive != nil {
		s.Options["derive_key"] = *raw.Derive
	}
	return nil
}

func (a *APIProxyConfig) UnmarshalJSON(data []byte) error {
	var raw struct {
		UseAutoAuthToken           any     `json:"use_auto_auth_token"`
		PrependConfiguredNamespace *bool   `json:"prepend_configured_namespace"`
		RequireRequestHeader       *bool   `json:"require_request_header"`
		EnforceConsistency         *string `json:"enforce_consistency"`
		WhenInconsistent           *string `json:"when_inconsistent"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw.UseAutoAuthToken != nil {
		mode := fmt.Sprint(raw.UseAutoAuthToken)
		a.UseAutoAuthToken = &mode
	}
	a.PrependConfiguredNamespace = raw.PrependConfiguredNamespace
	a.RequireRequestHeaderDefault = raw.RequireRequestHeader
	a.EnforceConsistency = raw.EnforceConsistency
	a.WhenInconsistent = raw.WhenInconsistent
	return nil
}

func (c *CacheConfig) UnmarshalJSON(data []byte) error {
	type alias CacheConfig
	var raw struct {
		alias
		Persist *struct {
			Type                    *string `json:"type"`
			Path                    *string `json:"path"`
			KeepAfterImport         *bool   `json:"keep_after_import"`
			ExitOnErr               *bool   `json:"exit_on_err"`
			ServiceAccountTokenFile *string `json:"service_account_token_file"`
		} `json:"persist"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = CacheConfig(raw.alias)
	if raw.Persist != nil {
		c.PersistentType = raw.Persist.Type
		c.Path = raw.Persist.Path
		c.KeepAfterImport = raw.Persist.KeepAfterImport
		c.ExitOnErr = raw.Persist.ExitOnErr
		c.ServiceAccountTokenFile = raw.Persist.ServiceAccountTokenFile
	}
	return nil
}

func (l *ListenerConfig) UnmarshalJSON(data []byte) error {
	type alias ListenerConfig
	var raw struct {
		alias
		ProxyAPI *struct {
			EnableQuit *bool `json:"enable_quit"`
		} `json:"proxy_api"`
		AgentAPI *struct {
			EnableQuit *bool `json:"enable_quit"`
		} `json:"agent_api"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*l = ListenerConfig(raw.alias)
	if raw.ProxyAPI != nil {
		l.EnableQuit = raw.ProxyAPI.EnableQuit
	}
	if raw.AgentAPI != nil {
		l.EnableQuit = raw.AgentAPI.EnableQuit
	}
	return nil
}

func putString(m map[string]any, key string, value string) {
	if value != "" {
		m[key] = value
	}
}
