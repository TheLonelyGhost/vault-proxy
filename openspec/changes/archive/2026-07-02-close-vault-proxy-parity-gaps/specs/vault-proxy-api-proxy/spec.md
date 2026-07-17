## MODIFIED Requirements

### Requirement: Listener support
The system SHALL support Vault Proxy-compatible TCP and Unix listeners with TLS configuration, request timeouts, default role behavior, `metrics_only` role behavior, common TCP listener limits, client certificate controls, and configured custom response headers.

#### Scenario: TCP listener accepts requests
- **WHEN** a config defines `listener "tcp"` with an address and TLS disabled
- **THEN** the proxy SHALL listen on that TCP address and accept HTTP requests.

#### Scenario: Metrics-only listener restricts routes
- **WHEN** a listener role is `metrics_only`
- **THEN** the listener SHALL serve metrics and SHALL NOT proxy Vault API requests or serve quit/cache-clear routes.

#### Scenario: TCP listener applies request limits
- **WHEN** a TCP listener configures request size, token header size, request duration, idle timeout, read timeout, read header timeout, or write timeout limits
- **THEN** the listener SHALL enforce those limits in Vault-compatible HTTP behavior.

#### Scenario: TCP listener applies TLS controls
- **WHEN** a TCP listener configures TLS min/max versions, cipher suites, client CA files, or client certificate verification behavior
- **THEN** the listener SHALL apply those TLS controls when accepting client connections.

#### Scenario: TCP listener applies custom response headers
- **WHEN** a TCP listener configures custom response headers for default, class, or specific status codes
- **THEN** responses from that listener SHALL include the matching configured headers unless the header is reserved by Vault behavior.

## ADDED Requirements

### Requirement: Enterprise consistency headers
The system SHALL enforce `api_proxy.enforce_consistency` and `api_proxy.when_inconsistent` by tracking Vault `X-Vault-Index` response headers and applying Vault Enterprise consistency request headers for proxied requests.

#### Scenario: Consistency index is tracked
- **WHEN** a proxied Vault response includes `X-Vault-Index`
- **THEN** the proxy SHALL record the latest consistency index for later proxied requests.

#### Scenario: Consistency is always enforced
- **WHEN** `api_proxy.enforce_consistency = "always"` and the proxy has recorded a Vault consistency index
- **THEN** subsequent proxied requests SHALL include `X-Vault-Index` with the recorded value.

#### Scenario: Inconsistent response fails through
- **WHEN** `api_proxy.when_inconsistent = "fail"` and Vault returns HTTP `412 Precondition Failed`
- **THEN** the proxy SHALL return the `412` response to the client without hiding it.

#### Scenario: Inconsistent response retries
- **WHEN** `api_proxy.when_inconsistent = "retry"` and Vault returns HTTP `412 Precondition Failed`
- **THEN** the proxy SHALL retry the request according to bounded Vault retry behavior before returning a final response to the client.

#### Scenario: Inconsistent response forwards to active node
- **WHEN** `api_proxy.when_inconsistent = "forward"` and consistency is enforced
- **THEN** proxied requests SHALL include `X-Vault-Inconsistent: forward-active-node` along with the tracked `X-Vault-Index`.
