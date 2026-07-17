## ADDED Requirements

### Requirement: Listener support
The system SHALL support Vault Proxy-compatible TCP and Unix listeners with TLS configuration, request timeouts, default role behavior, and `metrics_only` role behavior.

#### Scenario: TCP listener accepts requests
- **WHEN** a config defines `listener "tcp"` with an address and TLS disabled
- **THEN** the proxy SHALL listen on that TCP address and accept HTTP requests.

#### Scenario: Metrics-only listener restricts routes
- **WHEN** a listener role is `metrics_only`
- **THEN** the listener SHALL serve metrics and SHALL NOT proxy Vault API requests or serve quit/cache-clear routes.

### Requirement: Vault API forwarding
The system SHALL forward non-proxy API requests from eligible listeners to the configured Vault server while preserving method, path, query, body, and relevant headers.

#### Scenario: Request forwards to Vault
- **WHEN** a client sends `GET /v1/sys/health` to a default listener
- **THEN** the proxy SHALL forward the request to the configured Vault server and return the Vault response to the client.

### Requirement: Request header enforcement
The system SHALL enforce `require_request_header` by rejecting protected requests that do not include `X-Vault-Request: true`.

#### Scenario: Missing request header fails
- **WHEN** `require_request_header` is enabled and a client request lacks `X-Vault-Request: true`
- **THEN** the proxy SHALL return HTTP `412 Precondition Failed` without forwarding the request to Vault.

### Requirement: Auto-auth token proxy semantics
The system SHALL support `api_proxy.use_auto_auth_token` values `false`, `true`, and `force` with Vault Proxy-compatible token forwarding semantics.

#### Scenario: Use auto-auth token when client token absent
- **WHEN** `use_auto_auth_token = true`, auto-auth has a token, and the incoming request has no Vault token
- **THEN** the forwarded request SHALL include the auto-auth token.

#### Scenario: Preserve client token by default
- **WHEN** `use_auto_auth_token = true` and the incoming request has a Vault token
- **THEN** the forwarded request SHALL use the incoming client token.

#### Scenario: Force auto-auth token
- **WHEN** `use_auto_auth_token = "force"` and auto-auth has a token
- **THEN** the forwarded request SHALL use the auto-auth token even if the incoming request supplied a token.

### Requirement: Proxy API endpoints
The system SHALL expose Vault Proxy-compatible `/proxy/v1/metrics`, `/proxy/v1/cache-clear`, and `/proxy/v1/quit` behavior on eligible listeners.

#### Scenario: Quit disabled by default
- **WHEN** a client posts to `/proxy/v1/quit` on a listener without quit enabled
- **THEN** the proxy SHALL return HTTP `404 Not Found` and continue running.

#### Scenario: Quit enabled shuts down
- **WHEN** a client posts to `/proxy/v1/quit` on a listener with quit enabled
- **THEN** the proxy SHALL trigger graceful shutdown.

### Requirement: Namespace handling
The system SHALL support configured Vault namespaces and `api_proxy.prepend_configured_namespace` for proxied requests.

#### Scenario: Namespace is prepended
- **WHEN** a configured namespace is present and `prepend_configured_namespace = true`
- **THEN** proxied requests SHALL target the configured namespace or its child namespace based on incoming namespace headers.
