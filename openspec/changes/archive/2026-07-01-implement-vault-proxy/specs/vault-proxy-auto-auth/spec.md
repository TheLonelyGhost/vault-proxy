## ADDED Requirements

### Requirement: Auto-auth lifecycle
The system SHALL authenticate using a configured `auto_auth.method`, retry failed authentication with configured backoff, renew renewable tokens, and re-authenticate when tokens can no longer be renewed.

#### Scenario: Initial auth succeeds
- **WHEN** auto-auth is configured with valid credentials
- **THEN** the system SHALL obtain a Vault token and make it available to configured sinks and proxy token logic.

#### Scenario: Auth failure retries
- **WHEN** an auth attempt fails and `exit_on_err` is false
- **THEN** the system SHALL retry authentication using exponential backoff bounded by configured minimum and maximum values.

### Requirement: Auth methods
The system SHALL support Vault Proxy-compatible auto-auth method configuration and behavior for documented methods, including at minimum AppRole, token file, Kubernetes, JWT, TLS certificate, AWS, Azure, GCP, AliCloud, LDAP, Kerberos, Cloud Foundry, and OCI where feasible without Vault package dependencies.

#### Scenario: AppRole login reads credentials
- **WHEN** the AppRole method is configured with role ID and secret ID file paths
- **THEN** the system SHALL read the credentials and authenticate using the configured AppRole mount path.

#### Scenario: Token file method reads token
- **WHEN** the token file method is configured with a token file path
- **THEN** the system SHALL read the token and use it as the auto-auth token source.

### Requirement: File sinks
The system SHALL support file token sinks with path, mode, owner, group, wrapping, Diffie-Hellman token encryption, derived keys, and additional authenticated data behavior compatible with Vault Proxy.

#### Scenario: File sink writes token
- **WHEN** auto-auth obtains a token and a file sink is configured
- **THEN** the sink SHALL write the token material to the configured path using configured ownership and permissions.

#### Scenario: Exit after auth
- **WHEN** `exit_after_auth` is true and all configured sinks successfully write after authentication
- **THEN** the command SHALL exit with code `0`.

### Requirement: Re-authentication on credential changes
The system SHALL support re-authentication on new credentials for methods that can detect credential changes when `enable_reauth_on_new_credentials` is enabled.

#### Scenario: New credential triggers auth
- **WHEN** a supported auto-auth method detects new credentials and re-authentication is enabled
- **THEN** the system SHALL attempt to authenticate with the new credentials and update sinks after success.
