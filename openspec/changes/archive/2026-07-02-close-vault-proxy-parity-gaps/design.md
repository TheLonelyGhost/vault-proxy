## Context

Current compatibility work accepts many Vault Proxy CLI flags and HCL/JSON forms, but `docs/parity.md` identifies remaining drop-in gaps in runtime behavior. The implementation is intentionally standalone and must continue to avoid production dependencies on `github.com/hashicorp/vault` packages.

Relevant current seams:
- `internal/config` already parses most affected settings but lacks fields for the broader TCP listener surface.
- `internal/runtime` wires config, logging normalization, listeners, proxy, auto-auth, cache, and shutdown.
- `internal/proxy` owns forwarding, token/namespace injection, cache lookup/store, and proxy APIs.
- `internal/cache` owns dynamic/static entries, renewal, clear APIs, and current JSON encrypted persistence.
- `internal/autoauth` owns method implementations and currently uses generic login payload forwarding for several cloud/platform methods.
- `internal/parity` already requires a `vault` binary and runs basic CLI and proxy behavior comparisons.

The work should be implemented as parity-hardening slices with tests at each slice. Exact Vault internals are only worth matching where observable interoperability requires them, especially persistent cache format.

## Goals / Non-Goals

**Goals:**
- Close all known gaps listed in `docs/parity.md` or replace them with narrower documented non-goals backed by evidence.
- Keep the standalone dependency constraint intact: no production import of Vault packages.
- Pin parity tests to one expected Vault version per run and make mismatch failures explicit.
- Prefer observable parity first, then internal-format parity only where users exchange artifacts with Vault Proxy.
- Keep changes modular so logging, consistency, cache, listener, and auto-auth can be reviewed independently.

**Non-Goals:**
- Supporting every Enterprise-only scenario in local CI without fakes or externally provisioned Vault Enterprise.
- Implementing unrelated Vault Agent template behavior.
- Importing HashiCorp Vault packages to reuse internal proxy/cache implementations.
- Full cloud provider integration tests that require live cloud accounts.

## Decisions

### Stage parity tests before feature work

Add representative failing tests or fake-backed tests before each feature slice. Keep the full `go test ./...` path dependent on the pinned `vault` binary as existing docs require.

Alternative considered: implement all features first and add parity tests later. Rejected because these gaps are about subtle compatibility behavior, and late parity tests would make regressions hard to isolate.

### Build a small runtime logger with rotating file writer

Implement file logging in `internal/runtime` behind a small writer abstraction that supports Vault-compatible file naming and rotation. Runtime should route startup, shutdown, reload, and listener async errors through this logger while preserving stdout startup summary where existing behavior requires it.

Alternative considered: add a heavy structured logging dependency. Rejected unless needed, because current logging needs are small and the best change is minimal.

### Track consistency state in the proxy handler

Store the latest `X-Vault-Index` observed from Vault responses in the proxy handler. Inject the tracked index only when `enforce_consistency="always"`. Apply `when_inconsistent` as request behavior: `fail` returns Vault's `412`, `retry` retries bounded `412` responses, and `forward` adds `X-Vault-Inconsistent: forward-active-node`.

Alternative considered: put consistency logic inside `vaultclient`. Rejected because consistency policy is API-proxy config and depends on proxied request behavior, not generic Vault client behavior.

### Split static cache value storage from token authorization

Refactor static cache entries so the cached KV response is keyed by namespace and logical KV path, while token authorization is tracked separately per token/path. This matches the documented behavior that one initial Vault read can serve later authorized tokens without duplicating secret values. Record creation time for `Age` and emit `X-Cache` from proxy flow only for cache-eligible static reads.

Alternative considered: keep the current full request hash key and just add headers. Rejected because it would preserve false misses between tokens and fail the documented static-cache sharing behavior.

### Treat KV events as freshness invalidators first

Implement Enterprise KV event subscription as an invalidation path first. On update/delete events for cached KV paths, evict matching static entries. Refresh-on-event can be added later if needed, but eviction preserves correctness and avoids serving stale secrets.

Alternative considered: eagerly refresh cache entries on every event. Deferred because consistency and authorization handling around event-time refresh is more complex and not necessary for correctness.

### Use BoltDB only for persistent cache interoperability

Replace current JSON encrypted persistence with a Vault-compatible BoltDB persistent cache implementation for `persist "kubernetes"`. Determine the exact bucket/schema/encryption layout from the pinned Vault version source or from black-box cache files generated by `vault proxy`. The Kubernetes service account token participates in encryption or integrity validation, matching Vault Proxy docs.

Alternative considered: keep private JSON format and document non-interoperability. Rejected because `docs/parity.md` explicitly lists the format as a drop-in parity gap.

### Expand listener support in compatibility tiers

Tier 1 listener support: defaults, timeout aliases, request size, token header size, max request duration, TLS min/max/ciphers, client CA/client cert verification, and custom response headers. Tier 2 after that: PROXY protocol, X-Forwarded-For trust, redaction controls, and specialized unauthenticated endpoint flags if still needed.

Alternative considered: implement every Vault TCP listener setting at once. Rejected because the surface is broad and some settings are less relevant to proxy behavior than request/TLS/header compatibility.

### Implement cloud auto-auth method-specific payloads incrementally

Start with AWS IAM, Azure, and GCP because they are common and can be tested with fake metadata/signing endpoints. Then add AliCloud, OCI, Cloud Foundry, LDAP, and Kerberos. Each method should expose provider-specific credential resolution and actionable errors while still reusing the existing runner, sink, renewal, and retry logic.

Alternative considered: keep generic forwarding and rely on users to provide final login payloads. Rejected because Vault Agent-compatible auto-auth methods are expected to discover/sign provider identity material, not just relay static maps.

## Risks / Trade-offs

- Persistent cache schema mismatch -> Mitigate with black-box tests using cache files generated by the pinned Vault Proxy version before replacing current persistence.
- Enterprise KV events unavailable in local CI -> Mitigate with a small event-client interface and fake stream tests; keep real Enterprise checks documented/manual or gated.
- Log rotation edge cases differ from Vault -> Mitigate by testing path normalization, byte rotation, duration rotation, and retention against observed Vault behavior where feasible.
- Consistency retry can duplicate non-idempotent requests -> Mitigate by matching Vault Proxy behavior and limiting retry to configured `when_inconsistent="retry"` handling for `412` responses.
- Broader listener settings can introduce security regressions -> Mitigate with explicit TLS/client-cert tests and reserved-header filtering for custom response headers.
- Cloud auto-auth can grow dependency footprint -> Mitigate by using standard-library implementations where practical and narrow provider SDK dependencies only when needed and justified.

## Migration Plan

No persisted user data migration is required except persistent cache files. Existing private JSON cache files can be invalidated rather than migrated if they are not compatible with the new Vault-compatible BoltDB format, because cache contents are derived and refillable.

Rollout order:
1. Pin parity harness and add gap-focused tests.
2. Implement low-risk observable behavior: logging, consistency, static cache headers.
3. Implement static cache authorization/event freshness.
4. Implement listener compatibility tier 1.
5. Implement Vault-compatible persistent cache.
6. Implement method-specific cloud auto-auth in provider slices.
7. Update `docs/parity.md` and `docs/usage.md` as gaps close.

Rollback strategy:
- Logging can fall back to stderr/stdout if file writer creation fails according to config validation and startup error policy.
- Consistency behavior is opt-in through parsed `api_proxy` settings.
- Static cache remains disabled unless `cache_static_secrets` is true.
- Persistent cache can fail closed by invalidating cache entries and refetching from Vault.

## Open Questions

- Exact Vault v2.0.3 BoltDB persistent cache bucket/schema/encryption layout needs confirmation from source or generated cache fixtures.
- Whether CI should pin `Vault v2.0.3` specifically or accept a repository-configured pinned version variable.
- Whether listener Tier 2 items should be included in this change or split after Tier 1 closes the documented narrow-surface gap.
- Whether static cache event support should refresh entries eagerly after eviction once consistency handling is in place.
