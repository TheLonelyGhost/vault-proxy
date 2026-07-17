## 1. Project Setup

- [x] 1.1 Create `cmd/vault-proxy` entrypoint with process exit handling.
- [x] 1.2 Add internal package skeletons for `config`, `runtime`, `vaultclient`, `listener`, `proxy`, `autoauth`, `sink`, `cache`, `metrics`, and `signal`.
- [x] 1.3 Add repository `Taskfile.yml` adapted for binary `vault-proxy`, package `github.com/thelonelyghost/vault-proxy`, and 80% coverage threshold.
- [x] 1.4 Add repository `.golangci.yml` adapted for this Go module.
- [x] 1.5 Add dependency guard test or task that fails if production code imports `github.com/hashicorp/vault` or `github.com/hashicorp/vault/api`.

## 2. Configuration And CLI

- [x] 2.1 Implement CLI flag parsing for config paths, log options, Vault HTTP/TLS options, namespace, and `exit-after-auth`.
- [x] 2.2 Implement HCL and JSON config loading for files and directories.
- [x] 2.3 Implement deterministic composition for repeated config inputs and directory files.
- [x] 2.4 Implement config structs and validation for `vault`, `auto_auth`, `api_proxy`, `cache`, `listener`, telemetry/logging, PID file, idle connection, and keep-alive settings.
- [x] 2.5 Implement CLI/env/config precedence for Vault address, TLS, namespace, log settings, retries, idle connections, and keep-alives.
- [x] 2.6 Add unit tests for parsing, merge behavior, validation failures, and override precedence.

## 3. Vault HTTP Client

- [x] 3.1 Implement raw HTTP client construction with Vault address, TLS CA/cert/key, skip-verify, server name, namespace, retry, idle connection, and keep-alive settings.
- [x] 3.2 Implement generic request forwarding preserving method, path, query, body, and relevant headers.
- [x] 3.3 Implement helper calls for health/version, login, token lookup, token renew, lease renew, wrapping, unwrapping, and revoke operations.
- [x] 3.4 Add unit tests with `httptest.Server` for headers, namespace, retries, TLS options, and error handling.

## 4. Runtime Lifecycle

- [x] 4.1 Implement runtime coordinator that wires config, Vault clients, listeners, proxy handler, auto-auth, cache, metrics, and shutdown.
- [x] 4.2 Implement startup output and effective configuration summary.
- [x] 4.3 Implement PID file creation on successful start and cleanup on normal shutdown.
- [x] 4.4 Implement graceful shutdown for OS signals and quit endpoint triggers.
- [x] 4.5 Implement SIGHUP reload for log level and listener TLS materials.
- [x] 4.6 Implement supported SIGUSR2 pprof capture behavior or platform-safe no-op with tests.
- [x] 4.7 Add runtime lifecycle tests for start, shutdown, PID, and reload paths.

## 5. Listeners And API Proxy

- [x] 5.1 Implement TCP listener startup with TLS disable/enable, cert/key loading, reload hooks, and HTTP timeouts.
- [x] 5.2 Implement Unix listener startup and socket cleanup behavior.
- [x] 5.3 Implement default and `metrics_only` listener roles.
- [x] 5.4 Implement `require_request_header` enforcement using `X-Vault-Request: true` and `412` rejection.
- [x] 5.5 Implement reverse proxy handler for Vault API paths.
- [x] 5.6 Implement `/proxy/v1/metrics`, `/proxy/v1/cache-clear`, and `/proxy/v1/quit` routing with per-listener quit enablement.
- [x] 5.7 Implement `api_proxy.use_auto_auth_token` false/true/force token forwarding semantics.
- [x] 5.8 Implement `api_proxy.prepend_configured_namespace` namespace behavior.
- [x] 5.9 Add integration tests for TCP, Unix where supported, metrics-only, request-header enforcement, token forwarding, namespace forwarding, and quit behavior.

## 6. Auto-Auth Methods And Renewal

- [x] 6.1 Implement auto-auth orchestration with initial login, exponential backoff, token renewal, re-authentication, and `exit_on_err` behavior.
- [x] 6.2 Implement AppRole method with role ID and secret ID file handling, optional secret ID deletion, and wrapping path validation.
- [x] 6.3 Implement token file method.
- [x] 6.4 Implement Kubernetes method using service account token and configured role/mount path.
- [x] 6.5 Implement JWT method using configured token path or token value behavior.
- [x] 6.6 Implement TLS certificate auth method using configured client certificate behavior.
- [x] 6.7 Implement cloud and directory methods for AWS, Azure, GCP, AliCloud, LDAP, Kerberos, Cloud Foundry, and OCI to the extent required for documented parity.
- [x] 6.8 Implement `enable_reauth_on_new_credentials` for methods that can detect credential changes.
- [x] 6.9 Add unit and integration tests for local methods, renewal, backoff, auth failure, and re-authentication behavior.

## 7. Token Sinks

- [x] 7.1 Implement file sink with path, mode, owner, group, atomic write behavior, and permission handling.
- [x] 7.2 Implement sink response wrapping using Vault HTTP wrapping API.
- [x] 7.3 Implement Diffie-Hellman token encryption with `curve25519`, optional HKDF-derived key, nonce, public key envelope, and AAD/AAD env var handling.
- [x] 7.4 Implement multi-sink write coordination and error aggregation.
- [x] 7.5 Implement `exit_after_auth` success behavior after all sinks write.
- [x] 7.6 Add tests for file permissions, wrapping, encryption/decryption compatibility, multi-sink errors, and exit-after-auth.

## 8. Dynamic Cache

- [x] 8.1 Implement cache enablement and no-op behavior when no `cache` block is configured.
- [x] 8.2 Implement request uniqueness hashing over method, path, query, headers, and body according to Vault Proxy observable behavior.
- [x] 8.3 Implement eligible token creation response caching and managed-token indexing.
- [x] 8.4 Implement eligible leased secret response caching for managed tokens.
- [x] 8.5 Implement renewal loops for cached renewable tokens and leases.
- [x] 8.6 Implement eviction on renewal failure, max TTL, proxied token revocation, and proxied lease revocation.
- [x] 8.7 Implement `disable_caching_dynamic_secrets` behavior.
- [x] 8.8 Add tests for cache hit/miss, repeated request behavior, renewal, and eviction paths.

## 9. Static And Persistent Cache

- [x] 9.1 Implement static KV v1 and KV v2 cache eligibility and authorization checks.
- [x] 9.2 Implement static secret refresh/invalidation behavior using documented Vault event semantics where feasible.
- [x] 9.3 Implement `/proxy/v1/cache-clear` eviction by `request_path`, `lease`, `token`, `token_accessor`, and `all` with namespace handling.
- [x] 9.4 Implement Kubernetes persistent cache configuration, encrypted on-disk storage, restore, `keep_after_import`, and `exit_on_err` behavior.
- [x] 9.5 Implement persistent cache invalidation when restored auto-auth token is expired or invalid.
- [x] 9.6 Add tests for static cache, cache-clear variants, persistent restore, and invalidation.

## 10. Metrics And Logging

- [x] 10.1 Implement log level, log format, log file path normalization, rotation duration, rotation bytes, and max files behavior.
- [x] 10.2 Implement proxy metrics counters for auth success/failure, proxy success/client error/proxy error, cache hit, and cache miss.
- [x] 10.3 Implement metrics response formats required by Vault Proxy-compatible `/proxy/v1/metrics` behavior.
- [x] 10.4 Add tests for log config overrides, reloadable log level, metrics method restrictions, and metrics response shape.

## 11. Parity And Quality Gates

- [x] 11.1 Add black-box parity harness that can compare `vault proxy` and `vault-proxy` behavior when a compatible Vault binary is available.
- [x] 11.2 Add parity cases for CLI help/errors, representative config validation, proxy forwarding, auto-auth token use, cache-clear, metrics, and quit behavior.
- [x] 11.3 Add coverage enforcement task and ensure repository coverage is at least 80%.
- [x] 11.4 Run `task fmt`, `task vet`, `task lint`, and `task test:cover`; fix failures.
- [x] 11.5 Run `task vuln` and forbidden dependency checks; fix failures.
- [x] 11.6 Document any version assumptions or intentionally unsupported platform-specific behavior discovered during parity testing.
