## Context

The repository currently contains only a Go module and OpenSpec scaffolding. The target product is a standalone `vault-proxy` command that matches the observable behavior of HashiCorp Vault's `vault proxy` subcommand while avoiding a dependency on `github.com/hashicorp/vault` and `github.com/hashicorp/vault/api`.

This is an architectural clean-room implementation: source inspection, algorithm lifting, and selective copying are permitted, but the resulting command should have clean package boundaries and should not embed Vault's command/package graph. Public Vault documentation, Vault API behavior, and black-box parity checks against a real Vault binary should be used to define observable behavior.

## Goals / Non-Goals

**Goals:**

- Provide a `vault-proxy` binary with Vault Proxy-compatible flags, config grammar, endpoints, and runtime behavior.
- Keep implementation modular: config, runtime orchestration, listeners, proxying, Vault HTTP client, auto-auth, sinks, cache, metrics, and signals are separate packages.
- Use a purpose-built raw HTTP Vault client instead of importing Vault packages.
- Support HCL and JSON configuration, repeated `-config`, directory composition, flag/env/config precedence, and config validation.
- Support API proxy, auto-auth, cache, metrics, quit/cache-clear endpoints, logging, PID files, SIGHUP reload, and test/developer workflow requirements.
- Enforce at least 80% coverage and provide parity-oriented integration tests where feasible.

**Non-Goals:**

- Recreate the full Vault CLI or server.
- Depend on `github.com/hashicorp/vault`, `github.com/hashicorp/vault/api`, or Vault internal packages.
- Preserve Vault's internal package layout, type names, or command wiring when a simpler local structure is clearer.
- Implement Vault Enterprise server features beyond observable proxy behavior needed to pass through and handle documented consistency/cache semantics.

## Decisions

### Use a local Vault HTTP client

`internal/vaultclient` will implement the subset of Vault API interactions needed by the proxy using `net/http`: request forwarding, health/version checks, login requests, token lookup/renewal, lease renewal, wrapping, unwrapping, and namespace/header handling.

Alternatives considered:
- Import `github.com/hashicorp/vault/api`: rejected because user explicitly forbids dependency on underlying Vault packages.
- Shell out to `vault`: rejected because it complicates runtime, testing, error handling, and platform support.

### Split runtime into small packages

Implementation should use a coordinator package that wires independent components:

```text
cmd/vault-proxy
└─ internal/runtime
   ├─ config
   ├─ vaultclient
   ├─ listener
   ├─ proxy
   ├─ autoauth
   ├─ sink
   ├─ cache
   ├─ metrics
   └─ signal
```

This preserves behavior while avoiding the spaghetti risk of copying Vault's command graph.

Alternatives considered:
- Copy Vault's `command/proxy.go` and dependencies wholesale: rejected because it drags unrelated code and package coupling.
- Build one package first and refactor later: rejected because the initial scope is large enough that package seams are cheaper up front.

### Treat parity as observable behavior

Parity means matching external behavior: flags, config syntax, process lifecycle, HTTP endpoints, status codes, headers, token behavior, cache behavior, files written, and signal effects. Internal algorithms can differ if observable outcomes match.

Alternatives considered:
- Structural parity with Vault source: rejected because it conflicts with the goal of reducing technical debt.
- Documentation-only parity: rejected because some edge behavior must be confirmed through black-box tests.

### Implement feature slices behind integration tests

Work should proceed by feature slice: config, minimal proxy, auto-auth, sinks, cache, persistent cache, telemetry/signals, then parity hardening. Each slice should have unit coverage and at least one integration or black-box behavior test.

Alternatives considered:
- Build all subsystems before testing: rejected due risk and scope.
- Only unit test: rejected because proxy behavior is mostly integration behavior.

### Prefer conservative cache semantics first

Cache should be correct before clever. Dynamic token/lease caching should key requests according to observable Vault Proxy behavior, renew cached tokens/leases, evict on renewal failure, and evict on proxied revoke operations. Static secret caching and persistent cache should be added after dynamic cache is stable.

Alternatives considered:
- Cache every successful response: rejected because it can leak or stale unauthorized data.
- Skip cache initially: rejected because 1-for-1 capability parity requires it.

## Risks / Trade-offs

- Feature scope is large → implement in slices with tests and maintain a parity matrix.
- Vault API subtleties may be missed without `vault/api` → add black-box tests against real Vault where feasible.
- Auto-auth cloud methods require environment-specific credentials → unit test request construction and use integration tests for methods that can run locally.
- Static secret caching/event behavior may vary by Vault version → pin a target Vault version for parity tests and document version assumptions.
- Persistent cache can expose secrets if stored poorly → encrypt persisted entries and restrict file permissions; test restore/invalidation behavior.
- Copying algorithms can import hidden coupling → copy only after isolating the target behavior, then adapt into local package interfaces.
- Coverage target may incentivize low-value tests → require integration/parity tests for behavior-heavy code, not only coverage padding.
