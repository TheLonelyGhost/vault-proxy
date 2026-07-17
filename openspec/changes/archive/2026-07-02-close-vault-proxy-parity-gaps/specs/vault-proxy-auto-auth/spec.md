## MODIFIED Requirements

### Requirement: Auth methods
The system SHALL support Vault Proxy-compatible auto-auth method configuration and behavior for documented methods, including at minimum AppRole, token file, Kubernetes, JWT, TLS certificate, AWS, Azure, GCP, AliCloud, LDAP, Kerberos, Cloud Foundry, and OCI where feasible without Vault package dependencies; cloud and platform methods SHALL construct method-specific login payloads rather than blindly forwarding arbitrary config maps.

#### Scenario: AppRole login reads credentials
- **WHEN** the AppRole method is configured with role ID and secret ID file paths
- **THEN** the system SHALL read the credentials and authenticate using the configured AppRole mount path.

#### Scenario: Token file method reads token
- **WHEN** the token file method is configured with a token file path
- **THEN** the system SHALL read the token and use it as the auto-auth token source.

#### Scenario: AWS IAM method signs login payload
- **WHEN** the AWS auto-auth method is configured for IAM authentication
- **THEN** the system SHALL resolve AWS credentials using the configured/static/environment/metadata chain and send a Vault AWS IAM login payload with signed request material.

#### Scenario: Azure method reads metadata identity
- **WHEN** the Azure auto-auth method is configured without static credential payload material
- **THEN** the system SHALL obtain identity material from the Azure metadata endpoint or configured fake endpoint and authenticate with the configured Vault Azure mount.

#### Scenario: GCP method reads metadata identity
- **WHEN** the GCP auto-auth method is configured without static credential payload material
- **THEN** the system SHALL obtain identity or JWT material from the GCP metadata endpoint or configured fake endpoint and authenticate with the configured Vault GCP mount.

#### Scenario: Unsupported method-specific environment fails clearly
- **WHEN** a cloud or platform auto-auth method cannot obtain the provider-specific credentials required for login
- **THEN** authentication SHALL fail with an actionable method-specific error and retry according to auto-auth retry settings.
