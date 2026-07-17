## MODIFIED Requirements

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
