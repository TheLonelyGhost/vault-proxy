## Why

This repository should provide a discrete `vault-proxy` CLI that mirrors the observable behavior of `vault proxy` without depending on `github.com/hashicorp/vault` or its internal packages. A focused implementation can preserve feature parity while avoiding direct reuse of Vault's broad command/package graph and the technical debt that would follow from vendoring it wholesale.

## What Changes

- Add a standalone Go command named `vault-proxy`.
- Implement Vault Proxy-compatible configuration loading for HCL/JSON files, repeated `-config` flags, directory config composition, CLI flags, and environment-variable precedence.
- Implement Vault HTTP API proxying over TCP and Unix listeners, including TLS, request-header enforcement, metrics-only listeners, cache-clear, and optional quit endpoints.
- Implement auto-auth with token lifecycle management, token renewal, retry/backoff, supported auth methods, and file token sinks including wrapping/encryption behavior where required for parity.
- Implement dynamic secret/token caching, static secret caching, renewal management, cache eviction, cache-clear API behavior, and Kubernetes persistent cache support.
- Implement logging, telemetry metrics, PID file handling, shutdown signals, SIGHUP reload behavior, and SIGUSR2 profiling behavior where supported by the platform.
- Add automated tests, including black-box parity-oriented tests where practical, and enforce at least 80% Go coverage.
- Add repository-local `Taskfile.yml` and `.golangci.yml` adjusted for this module and binary.

## Capabilities

### New Capabilities

- `vault-proxy-cli`: Standalone command behavior, flags, configuration composition, runtime lifecycle, logging, and development tooling.
- `vault-proxy-api-proxy`: Vault API proxy listener behavior, request forwarding, TLS/listener handling, proxy endpoints, and namespace/token forwarding semantics.
- `vault-proxy-auto-auth`: Auto-auth methods, token renewal, retry behavior, and token sink behavior.
- `vault-proxy-cache`: Dynamic/static secret caching, renewal management, cache eviction, cache clear, and persistent cache behavior.
- `vault-proxy-quality`: Test, lint, coverage, and parity verification requirements for implementation readiness.

### Modified Capabilities

None.

## Impact

- New production code under `cmd/` and `internal/` for CLI, config, HTTP proxying, auto-auth, sinks, caching, metrics, and runtime orchestration.
- New tests covering units, integration paths, and observable compatibility against Vault behavior where feasible.
- New developer workflow files: `Taskfile.yml` and `.golangci.yml`.
- New dependencies should avoid `github.com/hashicorp/vault` and `github.com/hashicorp/vault/api`; lower-level non-Vault libraries may be used when they reduce risk and keep design clean.
