## MODIFIED Requirements

### Requirement: Static secret cache
The system SHALL support static KV v1 and KV v2 secret caching when `cache_static_secrets` is enabled and auto-auth is configured with sufficient capability to validate, authorize, refresh, and invalidate static secrets using Vault-compatible response headers and Enterprise KV event updates where available.

#### Scenario: Static secret cache hit
- **WHEN** static secret caching is enabled and a token is authorized for a cached KV secret
- **THEN** repeated reads for that secret SHALL be served from cache until invalidated or refreshed.

#### Scenario: Static cache response headers are emitted
- **WHEN** a KV static secret read is cache-eligible
- **THEN** the response SHALL include `X-Cache: MISS` when forwarded to Vault and cached, or `X-Cache: HIT` plus `Age` when served from the static cache.

#### Scenario: Static cache authorizes each token
- **WHEN** different tokens request the same cached KV secret
- **THEN** the proxy SHALL reuse the cached secret value only after confirming each token has capability to read that secret.

#### Scenario: Static cache refreshes token capabilities
- **WHEN** `static_secret_token_capability_refresh_interval` elapses for tokens known to the static cache
- **THEN** the proxy SHALL call Vault capabilities APIs and update cached token authorization according to `static_secret_token_capability_refresh_behavior`.

#### Scenario: Static cache invalidates on KV event
- **WHEN** Vault Enterprise KV event subscription reports an update or delete for a cached KV secret
- **THEN** the proxy SHALL evict or refresh matching static cache entries before serving later reads for that secret.

### Requirement: Persistent cache
The system SHALL support Vault-compatible Kubernetes persistent cache configuration that restores eligible cached tokens, leases, and static secrets from encrypted BoltDB local storage when auto-auth is configured and Kubernetes service account token integrity checks pass.

#### Scenario: Persistent cache restores valid entries
- **WHEN** a previous Vault-compatible proxy process wrote a Kubernetes persistent cache and the auto-auth token remains valid
- **THEN** a new process SHALL restore eligible cache entries and resume renewal management.

#### Scenario: Expired auto-auth invalidates persistent cache
- **WHEN** a persistent cache is restored but the auto-auth token is no longer valid
- **THEN** the system SHALL invalidate restored cache entries and require secrets to be fetched again.

#### Scenario: Kubernetes persistent cache uses service account token
- **WHEN** `persist "kubernetes"` is configured with a service account token file
- **THEN** the persistent cache SHALL use that token as part of its Vault-compatible encryption or integrity validation and SHALL fail restore when validation does not match.

#### Scenario: Persistent cache interoperates with Vault Proxy format
- **WHEN** a persistent cache file was written by the pinned Vault Proxy version with compatible cache entries
- **THEN** `vault-proxy` SHALL read the supported entries from that cache file without requiring migration to a private JSON format.
