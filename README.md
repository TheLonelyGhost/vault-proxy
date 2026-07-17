# vault-proxy

Standalone implementation of Vault Proxy, without dependencies on [HashiCorp Vault](https://github.com/hashicorp/vault).

## Quick Start

```sh
vault-proxy -config ./proxy.hcl
```

At least one `-config` path is required. Config paths may be files or directories. Repeated paths are composed in order; directory entries are loaded in deterministic filename order.

See `docs/usage.md` for supported flags, configuration syntax, and examples.

## Development

See all available tasks with `task --list`

```sh
task check
```

Parity tests require a compatible `vault` CLI on `PATH`.
