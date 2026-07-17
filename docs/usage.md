# vault-proxy Usage

`vault-proxy` starts a standalone Vault API proxy from one or more config files.

## Command

```sh
vault-proxy -config ./proxy.hcl
vault-proxy -config ./conf.d -config ./local.json
```

`-config` is required and repeatable. Each value may point to one file or one directory. Directory config files with `.hcl` or `.json` extensions are loaded in sorted filename order. Later config values override scalar fields from earlier files; repeated listeners, auto-auth methods, and sinks append. Runtime uses all listeners and sinks, but only the first configured auto-auth method is active.

## Flags

| Flag | Description |
|---|---|
| `-config` | Config file or directory. Required. Repeatable. |
| `-vault-addr` | Vault server address. |
| `-vault-cacert` | Vault CA certificate file. |
| `-vault-capath` | Vault CA certificate directory. Parsed and retained in config. |
| `-vault-client-cert` | Vault client certificate file. |
| `-vault-client-key` | Vault client key file. |
| `-vault-skip-verify` | Disable Vault TLS certificate verification. |
| `-vault-tls-server-name` | Vault TLS server name. |
| `-vault-namespace` | Vault namespace. |
| `-namespace` | Vault namespace, matching `vault proxy -namespace`. |
| `-vault-max-retries` | Vault HTTP retry count. |
| `-vault-max-idle-connections` | Vault HTTP idle connection limit. |
| `-vault-disable-keep-alives` | Disable Vault HTTP keep-alives. |
| `-log-level` | Log level override. Supported values: `trace`, `debug`, `info`, `warn`, `error`. |
| `-log-format` | Log format override. Supported values: `standard`, `json`. |
| `-log-file` | Log file path override. Directory paths use `proxy.log`; extensionless paths get `.log`. |
| `-log-rotate-duration` | Log rotation duration override. |
| `-log-rotate-bytes` | Log rotation byte limit override. |
| `-log-rotate-max-files` | Log rotation archive count override. |
| `-exit-after-auth` | Exit after auto-auth succeeds and all sinks write. |

## Precedence

Effective config is built in this order:

1. Config files and directories, in supplied `-config` order.
2. Environment variables.
3. Explicit CLI flags.

Supported environment variables:

| Environment Variable | Config Field |
|---|---|
| `VAULT_ADDR` | `vault.address` |
| `VAULT_CACERT` | `vault.ca_cert` |
| `VAULT_CAPATH` | `vault.ca_path` |
| `VAULT_CLIENT_CERT` | `vault.client_cert` |
| `VAULT_CLIENT_KEY` | `vault.client_key` |
| `VAULT_SKIP_VERIFY` | `vault.tls_skip_verify` |
| `VAULT_TLS_SERVER_NAME` | `vault.tls_server_name` |
| `VAULT_NAMESPACE` | `vault.namespace` |
| `VAULT_MAX_RETRIES` | `vault.max_retries` |
| `VAULT_MAX_IDLE_CONNECTIONS` | `vault.max_idle_connections` |
| `VAULT_DISABLE_KEEP_ALIVES` | `vault.disable_keep_alives` |
| `VAULT_LOG_LEVEL` | `logging.level` |
| `VAULT_LOG_FORMAT` | `logging.format` |
| `VAULT_PROXY_DISABLE_IDLE_CONNECTIONS` | `disable_idle_connections` |
| `VAULT_PROXY_DISABLE_KEEP_ALIVES` | `disable_keep_alives` |

## HCL Config Syntax

Top-level attributes:

```hcl
pid_file = "/run/vault-proxy.pid"
exit_after_auth = false

# Root logging aliases.
log_level = "info"
log_format = "standard"
log_file = "/var/log/vault-proxy.log"
log_rotate_duration = "24h"
log_rotate_bytes = 10485760
log_rotate_max_files = 10
```

Root logging aliases are parsed into the effective logging config. Runtime log file output and rotation are active when `log_file` is configured.

### `vault` Block

```hcl
vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/etc/ssl/vault-ca.pem"
  ca_path = "/etc/ssl/certs"
  client_cert = "/etc/vault/client.pem"
  client_key = "/etc/vault/client-key.pem"
  tls_skip_verify = false
  tls_server_name = "vault.example.com"
  namespace = "admin"
  max_retries = 2
  max_idle_connections = 100
  disable_keep_alives = false
  retry_wait_min = "100ms"
  retry_wait_max = "2s"
}
```

If no address is configured, `vault-proxy` defaults to `https://127.0.0.1:8200`. `client_cert` and `client_key` must be configured together. `ca_path` is supported. `vault.retry { num_retries = 5 }` is accepted as an alias for `max_retries`.

### `listener` Blocks

TCP listener:

```hcl
listener "tcp" {
  address = "127.0.0.1:8200"
  tls_disable = true
  role = "default"
  require_request_header = true
  enable_quit = false
  read_timeout = "30s"
  http_read_header_timeout = "10s"
  http_idle_timeout = "5m"
  write_timeout = "30s"
  max_request_size = 33554432
  max_token_header_size = 8192
  max_request_duration = "90s"
}
```

TLS listener example:

```hcl
listener "tcp" {
  address = "127.0.0.1:8200"
  tls_disable = false
  tls_cert_file = "/etc/vault-proxy/tls.crt"
  tls_key_file = "/etc/vault-proxy/tls.key"
  tls_min_version = "tls12"
  tls_max_version = "tls13"
  tls_client_ca_file = "/etc/vault-proxy/clients-ca.pem"
  tls_require_and_verify_client_cert = false
}
```

Unix listener:

```hcl
listener "unix" {
  socket_path = "/run/vault-proxy.sock"
  role = "default"
}
```

Supported listener roles are `default` and `metrics_only`. `metrics_only` serves `/proxy/v1/metrics` and rejects Vault API, quit, and cache-clear routes.

Tier 1 TCP listener compatibility includes default address `127.0.0.1:8200`, read/read-header/write/idle timeouts, request and token-header size limits, max request duration, TLS min/max versions, cipher suites, client CA files, client cert controls, and `custom_response_headers` for default/status-class/status-code matches. `X-Vault-*` custom response headers are rejected.

If listener `require_request_header` is true, proxied Vault API requests must include `X-Vault-Request: true`; missing headers receive `412 Precondition Failed`. If `api_proxy.require_request_header` is true, it becomes a default requirement for listeners that did not enable it. A listener cannot explicitly disable a true API-proxy default in the current implementation.

### `api_proxy` Block

```hcl
api_proxy {
  use_auto_auth_token = true
  prepend_configured_namespace = true
  require_request_header = false
  enforce_consistency = "always"
  when_inconsistent = "retry"
}
```

HCL `use_auto_auth_token` accepts booleans or the string `"force"`:

| Value | Behavior |
|---|---|
| `false` | Never inject the auto-auth token. |
| `true` | Use the auto-auth token only when the client sent no Vault token. |
| `"force"` | Always use the auto-auth token, replacing any client token. |

When `vault.namespace` is configured, proxied requests without `X-Vault-Namespace` receive that namespace. `prepend_configured_namespace = true` also prepends `vault.namespace` to incoming namespace values.

Enterprise consistency support tracks `X-Vault-Index` from Vault responses. With `enforce_consistency = "always"`, subsequent requests include the tracked index. `when_inconsistent = "fail"` returns Vault `412` responses, `"retry"` retries bounded `412` responses, and `"forward"` adds `X-Vault-Inconsistent: forward-active-node`.

### Proxy Endpoints

Default listeners support:

| Endpoint | Method | Behavior |
|---|---|---|
| `/proxy/v1/metrics` | `GET` | Returns Prometheus-style proxy metrics. |
| `/proxy/v1/cache-clear` | `POST` | Clears cache entries. Valid types: `request_path`, `lease`, `token`, `token_accessor`, `all`. |
| `/proxy/v1/quit` | `POST` | Triggers graceful shutdown only when `enable_quit = true` on that listener. |

Cache clear request examples. Official `value` payloads and explicit field payloads are both accepted:

```json
{"type":"all"}
{"type":"request_path","request_path":"/v1/kv/data/app","namespace":"admin"}
{"type":"request_path","value":"/v1/kv/data/app","namespace":"admin"}
{"type":"lease","lease":"database/creds/app/abcd"}
{"type":"token","token":"hvs..."}
{"type":"token","value":"hvs..."}
{"type":"token_accessor","token_accessor":"..."}
```

### `auto_auth` Block

```hcl
auto_auth {
  exit_on_err = false
  enable_reauth_on_new_credentials = true

  method {
    type = "approle"
    config = {
      role_id_file_path = "/etc/vault/role-id"
      secret_id_file_path = "/etc/vault/secret-id"
      remove_secret_id_file_after_reading = false
    }
  }

  sink {
    type = "file"
    config = {
      path = "/run/vault/token"
      mode = "0640"
    }
  }
}
```

Supported method labels:

| Method | Required or Common Options |
|---|---|
| `approle` | `role_id_file_path` required; `secret_id_file_path` optional; optional `remove_secret_id_file_after_reading`. Flat `method "approle" { ... }` is also accepted as an alias. |
| `token_file` or `token-file` | `token_file_path`. |
| `kubernetes` | Optional `role`; optional `token_path`; optional `mount_path`. Defaults token path to `/var/run/secrets/kubernetes.io/serviceaccount/token`. |
| `jwt` | `jwt` or `jwt_path`; optional `role`; optional `mount_path`. |
| `cert` or `tls` | Generic login payload options; optional `mount_path`. Vault client TLS certs come from the `vault` block. |
| `aws` | IAM login payload signing with `access_key` / `secret_key` or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`; optional `session_token`, `region`, `role`, `header_value`, `mount_path`. |
| `azure` | Uses `jwt` / `jwt_path` or Azure metadata token endpoint; optional `metadata_endpoint`, `resource`, `role`, `subscription_id`, `resource_group_name`, `vm_name`, `mount_path`. |
| `gcp` | Uses `jwt` / `jwt_path` or GCP metadata identity endpoint; optional `metadata_endpoint`, `audience`, `role`, `mount_path`. |
| `ldap` | Reads `username` and `password` or `password_file_path`; optional `remove_password_after_reading`, `mount_path`. |
| `alicloud`, `oci`, `kerberos`, `cf`, `cloud_foundry` | Validates required method-specific fields where feasible without Vault packages, then forwards supported payload options. Full provider SDK signing/SPNEGO parity is not implemented. |

Official `method { type = "..." config = {...} }` syntax and flat labeled `method "..." { ... }` syntax are both accepted.

### File Sinks

```hcl
auto_auth {
  sink "file" {
    path = "/run/vault/token"
    mode = "0640"
    owner = 1000
    group = 1000
    wrap_ttl = "5m"
    dh_type = "curve25519"
    dh_path = "/run/vault/client.pub"
    derive_key = true
    aad = "context"
    aad_env_var = "VAULT_PROXY_AAD"
  }
}
```

Supported file sink options:

| Option | Description |
|---|---|
| `path` | Output path. Required. |
| `mode` | Octal file mode string. Defaults to `0640`. |
| `owner` | Numeric owner UID. |
| `group` | Numeric group GID. |
| `wrap_ttl` | Wrap token material through Vault wrapping API before writing. |
| `dh_type` | Only `curve25519` is supported. |
| `dh_path` | File containing the client public key for encrypted token output. |
| `dh_public_key` | Non-official alias for an inline base64 X25519 public key. |
| `derive_key` | Parsed for compatibility. Current encryption always uses HKDF-derived AES-GCM keys. |
| `aad` | Additional authenticated data for encrypted output. |
| `aad_env_var` | Environment variable supplying AAD. Takes precedence over `aad` when set. |

### `cache` Block

```hcl
cache {
  disable_caching_dynamic_secrets = false
  cache_static_secrets = true
  persist "kubernetes" {
    path = "/var/lib/vault-proxy/cache.bin"
    keep_after_import = false
    exit_on_err = false
  }
}
```

The presence of a `cache` block enables cache behavior. Official `persist "kubernetes" { ... }` syntax and earlier flat `persistent_type` / `path` aliases are both accepted.

Dynamic cache stores eligible token creation responses and leased secret responses for managed tokens. Cached renewable tokens and leases are renewed by the runtime. Renewal failure, revocation, expiration, and cache-clear operations evict entries.

Static cache is limited to confirmed KV v1/v2 mounts. Before caching a static response, `vault-proxy` checks Vault mount metadata and `sys/capabilities-self` using the effective token and namespace. Cache-eligible static responses include `X-Cache: MISS` when stored and `X-Cache: HIT` plus `Age` when served from cache. Token capabilities refresh according to `static_secret_token_capability_refresh_interval` and `static_secret_token_capability_refresh_behavior`. Vault Enterprise KV event streams invalidate matching cached paths.

For `persist "kubernetes"`, persistent cache writes Vault-compatible BoltDB storage to `path/vault-agent-cache.db` using encrypted `go-kms-wrapping` entries and the Kubernetes service account token as additional authenticated data. `keep_after_import = false` removes the persisted cache file after restore. Earlier flat `path` without `persistent_type = "kubernetes"` keeps legacy encrypted JSON behavior for compatibility.

### `telemetry` Block

```hcl
telemetry {
  prometheus_retention_time = "30s"
}
```

`prometheus_retention_time` is parsed and retained. Runtime telemetry retention behavior is not implemented yet.

### `logging` Block

```hcl
logging {
  level = "info"
  format = "json"
  file_path = "/var/log/vault-proxy.log"
  rotation_duration = "24h"
  rotation_bytes = 10485760
  max_files = 10
}
```

Supported levels: `trace`, `debug`, `info`, `warn`, `error`.

Supported formats: `standard`, `json`.

Logging fields are parsed, validated, normalized, and used for runtime file output. `rotation_bytes`, `rotation_duration`, and `max_files` rotate timestamped archives.

## Complete HCL Example

```hcl
pid_file = "/run/vault-proxy.pid"

vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/etc/ssl/vault-ca.pem"
  namespace = "admin"
  max_retries = 2
}

auto_auth {
  method "approle" {
    role_id_file_path = "/etc/vault/role-id"
    secret_id_file_path = "/etc/vault/secret-id"
  }

  sink "file" {
    path = "/run/vault/token"
    mode = "0600"
  }
}

api_proxy {
  use_auto_auth_token = true
  prepend_configured_namespace = true
  require_request_header = true
}

cache {
  enabled = true
  cache_static_secrets = true
  path = "/var/lib/vault-proxy/cache.bin"
}

listener "tcp" {
  address = "127.0.0.1:8200"
  tls_disable = true
  enable_quit = false
}

listener "tcp" {
  address = "127.0.0.1:9200"
  tls_disable = true
  role = "metrics_only"
}

logging {
  level = "info"
  format = "json"
}
```

## JSON Config Syntax

JSON uses the documented JSON tag names, such as `auto_auth`, `api_proxy`, `listener`, and `pid_file`. Repeated HCL blocks become arrays. Method and sink options live under `config` maps. Root HCL logging aliases such as `log_level` and `log_rotate_bytes` are not JSON fields; use the `logging` object in JSON.

Durations in JSON use Go `time.Duration` numeric values in nanoseconds. HCL duration fields use strings such as `"30s"` or `"2h"`.

In JSON, `api_proxy.use_auto_auth_token` must be a string: `"false"`, `"true"`, or `"force"`.

```json
{
  "pid_file": "/run/vault-proxy.pid",
  "vault": {
    "address": "https://vault.example.com:8200",
    "namespace": "admin",
    "max_retries": 2
  },
  "auto_auth": {
    "method": [
      {
        "type": "token_file",
        "config": {
          "token_file_path": "/run/secrets/vault-token"
        }
      }
    ],
    "sink": [
      {
        "type": "file",
        "config": {
          "path": "/run/vault/token",
          "mode": "0600"
        }
      }
    ]
  },
  "api_proxy": {
    "use_auto_auth_token": "true",
    "prepend_configured_namespace": true
  },
  "listener": [
    {
      "type": "tcp",
      "address": "127.0.0.1:8200",
      "tls_disable": true
    }
  ],
  "logging": {
    "level": "info",
    "format": "json"
  }
}
```

## Validation Rules

- `vault.address` is required after precedence is applied.
- `vault.client_cert` and `vault.client_key` must be configured together.
- `vault.max_retries` and `vault.max_idle_connections` must be non-negative.
- TCP listeners default to `127.0.0.1:8200` when `address` is omitted.
- Unix listeners require `socket_path` or `address`.
- Listener roles must be `default` or `metrics_only`.
- Listener `tls_cert_file` and `tls_key_file` must be configured together. If listener TLS is enabled, both files are required at startup.
- `api_proxy.use_auto_auth_token` must be `false`, `true`, or `force`; JSON uses string values.
- `logging.level` must be `trace`, `debug`, `info`, `warn`, or `error`.
- `logging.format` must be `standard` or `json`.
- Logging rotation bytes and max files must be non-negative.
