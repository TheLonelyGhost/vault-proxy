## ADDED Requirements

### Requirement: Dynamic secret and token cache
The system SHALL enable dynamic caching when a `cache` block is configured and dynamic caching is not disabled, caching eligible token creation responses and leased secret responses associated with managed tokens.

#### Scenario: Eligible token response cached
- **WHEN** an eligible token creation request is made through the proxy
- **THEN** the system SHALL cache the response and manage renewal for the cached token when renewable.

#### Scenario: Repeated eligible request hits cache
- **WHEN** an identical eligible request is repeated while its cached response remains valid
- **THEN** the system SHALL return the cached response rather than forwarding a duplicate request to Vault.

### Requirement: Cache renewal and eviction
The system SHALL renew cached tokens and leases when possible and evict cache entries when renewal fails, max TTL is reached, or relevant revoke operations are observed through the proxy.

#### Scenario: Renewal failure evicts entry
- **WHEN** renewal of a cached lease or token fails permanently
- **THEN** the system SHALL evict the corresponding cache entry.

#### Scenario: Revocation evicts related entries
- **WHEN** a token or lease revocation request succeeds through the proxy
- **THEN** the system SHALL evict related cache entries.

### Requirement: Cache clear API
The system SHALL implement `POST /proxy/v1/cache-clear` with eviction by `request_path`, `lease`, `token`, `token_accessor`, and `all`, including namespace handling for request path eviction.

#### Scenario: Clear all cache
- **WHEN** a client posts `{"type":"all"}` to `/proxy/v1/cache-clear`
- **THEN** the system SHALL clear all cache entries and return HTTP `200` with a JSON response.

#### Scenario: Cache clear without cache succeeds
- **WHEN** no cache is enabled and a client posts a valid cache-clear request
- **THEN** the system SHALL return HTTP `200` without evicting entries.

### Requirement: Static secret cache
The system SHALL support static KV v1 and KV v2 secret caching when `cache_static_secrets` is enabled and auto-auth is configured with sufficient capability to validate and refresh static secrets.

#### Scenario: Static secret cache hit
- **WHEN** static secret caching is enabled and a token is authorized for a cached KV secret
- **THEN** repeated reads for that secret SHALL be served from cache until invalidated or refreshed.

### Requirement: Persistent cache
The system SHALL support Kubernetes persistent cache configuration that restores eligible cached tokens, leases, and static secrets from encrypted local storage when auto-auth is configured.

#### Scenario: Persistent cache restores valid entries
- **WHEN** a previous proxy process wrote a persistent cache and the auto-auth token remains valid
- **THEN** a new process SHALL restore eligible cache entries and resume renewal management.

#### Scenario: Expired auto-auth invalidates persistent cache
- **WHEN** a persistent cache is restored but the auto-auth token is no longer valid
- **THEN** the system SHALL invalidate restored cache entries and require secrets to be fetched again.
