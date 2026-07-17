# Vault Proxy Parity

Target parity is observable behavior for Vault Proxy-compatible CLI flags, config validation, forwarding, auto-auth token use, cache-clear, metrics, quit, and representative lifecycle behavior.

Current compatibility work:
- Official HCL forms are accepted for `auto_auth.method`, `auto_auth.sinks`, `listener.proxy_api`, `vault.retry`, and `cache.persist`.
- Official JSON forms are accepted for `auto_auth.sinks`, `api_proxy.use_auto_auth_token` booleans, `listener.proxy_api`, and `cache.persist`.
- Official cache-clear `value` payloads are accepted alongside earlier explicit fields.
- `-namespace`, log rotation flags, `VAULT_PROXY_DISABLE_IDLE_CONNECTIONS`, and `VAULT_PROXY_DISABLE_KEEP_ALIVES` are accepted.
- Log file output and rotation are implemented with Vault-compatible path normalization.
- API proxy consistency options enforce `X-Vault-Index`, `X-Vault-Inconsistent`, and bounded `412` retry behavior.
- Static secret cache emits `X-Cache` / `Age`, refreshes token capabilities, and invalidates cached KV entries from Enterprise event streams.
- Kubernetes persistent cache uses Vault-compatible BoltDB buckets and `go-kms-wrapping` encrypted entries with service account token AAD.
- AWS, Azure, GCP, and LDAP auto-auth perform method-specific credential or metadata payload construction; less common platform methods validate required fields and retain generic payload forwarding where provider SDK behavior is not replicated.
- Tier 1 TCP listener options are implemented for common timeouts, request limits, TLS controls, client cert controls, and custom response headers.

Known remaining gaps before exact drop-in parity:
- AliCloud, OCI, Cloud Foundry, and Kerberos auto-auth do not fully replicate provider SDK signing or SPNEGO behavior.
- Listener support still excludes Tier 2 TCP listener features such as PROXY protocol, X-Forwarded-For trust controls, redaction controls, and specialized unauthenticated endpoint flags.
- Static secret cache invalidates on KV events rather than eagerly refreshing changed values.

Current harness:
- `internal/parity` requires a compatible `vault` binary on `PATH`; absence is a test failure.
- CLI help/errors are compared for representative terms.
- Proxy behavior harness requires the same mandatory CLI plus a managed Vault dev server fixture for full request/response comparison.

Version assumptions:
- Parity checks use a single pinned Vault version per CI run. Override with `VAULT_PROXY_PARITY_VAULT_VERSION`; default is `v2.0.3`.
- Platform-specific signal behavior may no-op for unsupported signals; current SIGUSR2 behavior is a safe no-op.

Testing requirement:
- Developers and CI MUST install `vault` and ensure it is available on `PATH` before running `go test ./...` or `task test:cover`.
