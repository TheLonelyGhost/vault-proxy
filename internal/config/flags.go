package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"
)

var ErrMissingConfig = errors.New("at least one -config path is required")

func ParseFlags(args []string, stderr io.Writer) (CLI, error) {
	flags := flag.NewFlagSet("vault-proxy", flag.ContinueOnError)
	flags.SetOutput(stderr)

	var cli CLI
	flags.Var((*configPaths)(&cli.ConfigPaths), "config", "path to a Vault Proxy config file or directory")

	var vaultAddress string
	var vaultCACert string
	var vaultCAPath string
	var vaultClientCert string
	var vaultClientKey string
	var vaultTLSSkipVerify bool
	var vaultTLSServerName string
	var vaultNamespace string
	var vaultMaxRetries int
	var vaultMaxIdleConnections int
	var vaultDisableKeepAlives bool
	var logLevel string
	var logFormat string
	var logFilePath string
	var logRotateDuration time.Duration
	var logRotateBytes int
	var logRotateMaxFiles int
	var exitAfterAuth bool

	flags.StringVar(&vaultAddress, "vault-addr", "", "Vault server address")
	flags.StringVar(&vaultCACert, "vault-cacert", "", "Vault CA certificate path")
	flags.StringVar(&vaultCAPath, "vault-capath", "", "Vault CA certificate directory")
	flags.StringVar(&vaultClientCert, "vault-client-cert", "", "Vault client certificate path")
	flags.StringVar(&vaultClientKey, "vault-client-key", "", "Vault client key path")
	flags.BoolVar(&vaultTLSSkipVerify, "vault-skip-verify", false, "disable Vault TLS certificate verification")
	flags.StringVar(&vaultTLSServerName, "vault-tls-server-name", "", "Vault TLS server name")
	flags.StringVar(&vaultNamespace, "vault-namespace", "", "Vault namespace")
	flags.StringVar(&vaultNamespace, "namespace", "", "Vault namespace")
	flags.IntVar(&vaultMaxRetries, "vault-max-retries", 0, "Vault HTTP max retries")
	flags.IntVar(&vaultMaxIdleConnections, "vault-max-idle-connections", 0, "Vault HTTP max idle connections")
	flags.BoolVar(&vaultDisableKeepAlives, "vault-disable-keep-alives", false, "disable Vault HTTP keep-alives")
	flags.StringVar(&logLevel, "log-level", "", "log level")
	flags.StringVar(&logFormat, "log-format", "", "log format")
	flags.StringVar(&logFilePath, "log-file", "", "log file path")
	flags.DurationVar(&logRotateDuration, "log-rotate-duration", 0, "log rotate duration")
	flags.IntVar(&logRotateBytes, "log-rotate-bytes", 0, "log rotate byte limit")
	flags.IntVar(&logRotateMaxFiles, "log-rotate-max-files", 0, "log rotate max files")
	flags.BoolVar(&exitAfterAuth, "exit-after-auth", false, "exit after successful auto-auth and sink writes")

	if err := flags.Parse(args); err != nil {
		return CLI{}, err
	}
	if len(cli.ConfigPaths) == 0 {
		return CLI{}, ErrMissingConfig
	}

	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "vault-addr":
			cli.Overrides.VaultAddress = ptr(vaultAddress)
		case "vault-cacert":
			cli.Overrides.VaultCACert = ptr(vaultCACert)
		case "vault-capath":
			cli.Overrides.VaultCAPath = ptr(vaultCAPath)
		case "vault-client-cert":
			cli.Overrides.VaultClientCert = ptr(vaultClientCert)
		case "vault-client-key":
			cli.Overrides.VaultClientKey = ptr(vaultClientKey)
		case "vault-skip-verify":
			cli.Overrides.VaultTLSSkipVerify = ptr(vaultTLSSkipVerify)
		case "vault-tls-server-name":
			cli.Overrides.VaultTLSServerName = ptr(vaultTLSServerName)
		case "vault-namespace", "namespace":
			cli.Overrides.VaultNamespace = ptr(vaultNamespace)
		case "vault-max-retries":
			cli.Overrides.VaultMaxRetries = ptr(vaultMaxRetries)
		case "vault-max-idle-connections":
			cli.Overrides.VaultMaxIdleConnections = ptr(vaultMaxIdleConnections)
		case "vault-disable-keep-alives":
			cli.Overrides.VaultDisableKeepAlives = ptr(vaultDisableKeepAlives)
		case "log-level":
			cli.Overrides.LogLevel = ptr(logLevel)
		case "log-format":
			cli.Overrides.LogFormat = ptr(logFormat)
		case "log-file":
			cli.Overrides.LogFilePath = ptr(logFilePath)
		case "log-rotate-duration":
			cli.Overrides.LogRotateDuration = ptr(logRotateDuration)
		case "log-rotate-bytes":
			cli.Overrides.LogRotateBytes = ptr(logRotateBytes)
		case "log-rotate-max-files":
			cli.Overrides.LogRotateMaxFiles = ptr(logRotateMaxFiles)
		case "exit-after-auth":
			cli.Overrides.ExitAfterAuth = ptr(exitAfterAuth)
		}
	})

	return cli, nil
}

type configPaths []string

func (p *configPaths) String() string {
	if p == nil {
		return ""
	}
	return fmt.Sprint([]string(*p))
}

func (p *configPaths) Set(value string) error {
	*p = append(*p, value)
	return nil
}

func ptr[T any](v T) *T { return &v }
