# vault-proxy-cli Specification

## Purpose

Define standalone command, configuration loading, runtime lifecycle, and developer tooling behavior for `vault-proxy`.

## Requirements

### Requirement: Standalone command
The system SHALL provide a discrete executable command named `vault-proxy` that starts Vault Proxy behavior without requiring `vault proxy` or any `github.com/hashicorp/vault` package dependency.

#### Scenario: Binary starts with config
- **WHEN** a user runs `vault-proxy -config=/path/to/proxy.hcl`
- **THEN** the command SHALL load the configuration and start configured proxy services.

#### Scenario: Missing config fails
- **WHEN** a user runs `vault-proxy` without at least one `-config` value
- **THEN** the command SHALL exit non-zero and report that at least one config path is required.

### Requirement: Configuration loading
The system SHALL load Vault Proxy-compatible HCL and JSON configuration from one or more files or directories, merge repeated `-config` inputs in deterministic order, and validate unsupported or invalid settings before starting runtime services.

#### Scenario: Multiple config files compose
- **WHEN** a user supplies multiple `-config` flags
- **THEN** the system SHALL compose the files into one effective configuration before validation.

#### Scenario: Directory config composes
- **WHEN** a user supplies `-config` pointing to a directory
- **THEN** the system SHALL load supported config files in deterministic order and compose them into the effective configuration.

### Requirement: Override precedence
The system SHALL apply Vault Proxy-compatible precedence for config values, environment variables, and CLI flags, with CLI flags taking precedence over environment variables and environment variables taking precedence over file configuration where documented.

#### Scenario: Vault address env overrides config
- **WHEN** the config file sets `vault.address` and `VAULT_ADDR` is set
- **THEN** the effective Vault address SHALL use `VAULT_ADDR` unless an explicit CLI override has higher precedence.

### Requirement: Runtime lifecycle
The system SHALL support startup output, PID file creation/removal, graceful shutdown, SIGHUP reload of supported settings, and supported platform signal behavior.

#### Scenario: PID file lifecycle
- **WHEN** `pid_file` is configured and the proxy starts successfully
- **THEN** the system SHALL write its process ID to that file and remove it during normal shutdown.

#### Scenario: SIGHUP reload
- **WHEN** the process receives SIGHUP
- **THEN** the system SHALL reload supported dynamic settings including log level and listener TLS material without restarting.

### Requirement: Logging and tooling
The system SHALL provide Vault Proxy-compatible log flags and config fields, SHALL write runtime logs to configured log files, SHALL rotate log files according to configured duration, byte, and archive-count settings, and SHALL provide repository tooling for build, lint, test, coverage, and cleanup tasks.

#### Scenario: Development workflow files exist
- **WHEN** a developer inspects the repository
- **THEN** `Taskfile.yml` and `.golangci.yml` SHALL exist and be adjusted for the `vault-proxy` module and binary.

#### Scenario: Log file receives runtime output
- **WHEN** `log_file` or `logging.file_path` is configured and the proxy emits runtime log messages
- **THEN** the system SHALL write those log messages to the normalized log file path using the configured log format and level.

#### Scenario: Log file path follows Vault naming rules
- **WHEN** a configured log file path names a directory or a path without an extension
- **THEN** the system SHALL use Vault-compatible log file naming by selecting `proxy.log` for directory paths and adding `.log` to paths without an extension.

#### Scenario: Log file rotates by configured limits
- **WHEN** configured rotation duration or rotation byte limits are reached
- **THEN** the system SHALL rotate the active log file with a timestamped archive name and SHALL enforce configured archive retention.
