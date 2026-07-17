## MODIFIED Requirements

### Requirement: Parity verification
The system SHALL include parity-oriented tests or documented checks that compare observable behavior against one pinned Vault Proxy version per run where feasible.

#### Scenario: CLI help parity checked
- **WHEN** parity tests run in an environment with the pinned compatible Vault binary
- **THEN** the tests SHALL compare relevant `vault proxy` and `vault-proxy` observable CLI behavior.

#### Scenario: Proxy behavior parity checked
- **WHEN** parity tests run with a Vault dev server and representative proxy configuration
- **THEN** the tests SHALL compare representative request/response behavior between Vault Proxy and `vault-proxy`.

#### Scenario: Pinned Vault version mismatch fails clearly
- **WHEN** parity tests run and the available `vault` binary version differs from the configured pinned version
- **THEN** the tests SHALL fail clearly before comparing behavior.

#### Scenario: Closed parity gaps are exercised
- **WHEN** parity tests run with prerequisites for a closed parity gap
- **THEN** the tests SHALL compare representative logging, consistency, static cache header, persistent cache, listener, or auto-auth behavior for that gap against the pinned Vault Proxy version.
