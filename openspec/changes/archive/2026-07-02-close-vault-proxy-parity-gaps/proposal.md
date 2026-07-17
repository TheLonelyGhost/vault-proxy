## Why

`docs/parity.md` documents remaining observable gaps between this standalone `vault-proxy` and HashiCorp Vault Proxy. Closing these gaps reduces migration risk for users expecting drop-in behavior for logging, Enterprise consistency, static caching, persistent caching, listener configuration, and cloud auto-auth methods.

## What Changes

- Implement runtime log file output and Vault-compatible log rotation behavior for parsed logging flags and config fields.
- Enforce `api_proxy.enforce_consistency` and `api_proxy.when_inconsistent` with Vault Enterprise consistency headers and retry behavior.
- Expand static secret caching to emit `X-Cache` and `Age`, share cached KV values across authorized tokens, refresh token capabilities, and subscribe to KV event updates when available.
- Replace current JSON persistent cache storage with Vault-compatible Kubernetes persistent cache behavior backed by BoltDB and Kubernetes service account token integrity checks.
- Broaden TCP listener compatibility for common Vault listener settings, including timeout aliases, request limits, TLS options, client certificate controls, and custom response headers.
- Replace generic cloud auto-auth forwarding with method-specific implementations for cloud/platform methods where feasible without depending on `github.com/hashicorp/vault` packages.
- Expand parity tests to pin one Vault version per run and compare representative behavior for each closed gap.

## Capabilities

### New Capabilities

- None.

### Modified Capabilities

- `vault-proxy-cli`: Logging behavior changes from parsed-only to functional file output and rotation; parity harness gains pinned-version validation.
- `vault-proxy-api-proxy`: Enterprise consistency options become enforced behavior; listener support expands for Vault-compatible TCP listener settings.
- `vault-proxy-cache`: Static cache response headers, KV event freshness, capability refresh, and Vault-compatible Kubernetes persistent cache behavior become required.
- `vault-proxy-auto-auth`: Cloud/platform auto-auth methods move from generic payload forwarding to method-specific Vault Agent-compatible behavior where feasible.
- `vault-proxy-quality`: Parity verification becomes pinned to a single expected Vault version per run and expands to cover the closed gaps.

## Impact

- Affected packages: `internal/runtime`, `internal/proxy`, `internal/cache`, `internal/listener`, `internal/config`, `internal/autoauth`, `internal/vaultclient`, and `internal/parity`.
- New dependency likely needed for BoltDB-compatible persistent cache storage.
- Static secret event freshness depends on Vault Enterprise event endpoints; tests should use fakes where Enterprise Vault is unavailable.
- Cloud auto-auth tests should avoid real cloud calls by using fake metadata, token, and signing endpoints.
