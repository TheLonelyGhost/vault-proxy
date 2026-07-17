package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type LookupEnv func(string) (string, bool)

func Load(paths []string, lookup LookupEnv, overrides Overrides) (*Config, error) {
	cfg, err := LoadFiles(paths)
	if err != nil {
		return nil, err
	}
	ApplyEnv(cfg, lookup)
	ApplyOverrides(cfg, overrides)
	ApplyDefaults(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func ApplyDefaults(cfg *Config) {
	if cfg == nil {
		return
	}
	if cfg.Vault == nil {
		cfg.Vault = &VaultConfig{}
	}
	if cfg.Vault.Address == nil {
		cfg.Vault.Address = ptr("https://127.0.0.1:8200")
	}
	if hasDisable(cfg.DisableKeepAlives, "proxying") || hasDisable(cfg.DisableKeepAlives, "auto-auth") {
		cfg.Vault.DisableKeepAlives = ptr(true)
	}
}

func hasDisable(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func LoadFiles(paths []string) (*Config, error) {
	var merged Config
	for _, path := range paths {
		files, err := expandPath(path)
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			cfg, err := loadFile(file)
			if err != nil {
				return nil, err
			}
			merged.Merge(cfg)
		}
	}
	return &merged, nil
}

func expandPath(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat config path %q: %w", path, err)
	}
	if !info.IsDir() {
		return []string{path}, nil
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("read config directory %q: %w", path, err)
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if supportedConfigFile(name) {
			files = append(files, filepath.Join(path, name))
		}
	}
	slices.Sort(files)
	return files, nil
}

func supportedConfigFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".hcl", ".json":
		return true
	default:
		return false
	}
}

func loadFile(path string) (*Config, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return loadJSONFile(path)
	case ".hcl":
		return loadHCLFile(path)
	default:
		return nil, fmt.Errorf("unsupported config file extension for %q", path)
	}
}

func loadJSONFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode JSON config %q: %w", path, err)
	}
	return &cfg, nil
}
