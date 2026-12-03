# Integrations & Credentials Guide

This guide documents every **token, scope, permission, credential storage mechanism, and
prerequisite** needed to connect `glpi-hive` to its optional partner tools and LLM
providers.

> **Security rule**: Never commit real secrets to git. Store GLPI plugin secrets via
> GLPI's configuration UI (encrypted at rest by `Hooks::SECURED_CONFIGS` / `GLPIKey`),
> and pass Rust server secrets via environment variables (`GLPI_HIVE_*`) or root-only
> (`chmod 0600`) secret files.

---

## 1. LLM Providers (Hybrid On-Premise & Cloud)

`glpi-hive` talks to every LLM and embedding provider over a single OpenAI-compatible
HTTP/SSE interface (`/v1/chat/completions`, `/v1/embeddings`).

### On-Premise (Ollama, vLLM, llama.cpp) — Recommended for Private/Restricted Data
- **Configuration**: `base_url` (e.g. `http://127.0.0.1:11434/v1` for Ollama or
  `http://127.0.0.1:8000/v1` for vLLM), `model`, `is_local = true`.
- **Credentials**: No API key required on loopback/private VLAN, or an optional Bearer
  token (`api_key`) if fronted by an internal reverse proxy.
- **Data sovereignty**: By default, `routing.force_local_for_embeddings = true` and
  `routing.force_local_for_restricted = true` keep embeddings, private tickets, and
  `local_only_entities` strictly on-premise.

### Cloud OpenAI-Compatible (Mistral, OpenAI, Azure OpenAI) — Optional
- **Configuration**: `base_url` (e.g. `https://api.mistral.ai/v1`), `model`,
  `is_local = false`.
- **Credentials**: Scoped API key supplied via server environment variable
  (`GLPI_HIVE_LLM__PROFILES__CLOUD_CHAT__API_KEY`) or GLPI `SECURED_CONFIGS`.
- **FinOps**: Configure daily per-entity and per-user request/token budgets in
  `QuotaPolicy` (`server/src/quota.rs`).

---

## 2. SharePoint Online (Microsoft Graph Delta API)

`glpi-hive` performs **read-only** incremental document synchronization via
`/sites/{site_id}/drives/{drive_id}/root/delta` using Entra ID OAuth2
client-credentials flow.

- **Prerequisite**: Register an Entra ID (Azure AD) application and collect:
  - `tenant_id` (Directory ID)
  - `client_id` (Application ID)
  - `client_secret` (or client certificate, rotated on a schedule; stored in server env)
  - Target `site_id` and `drive_id`
- **Microsoft Graph Application Permissions (least privilege)**:
  - **Recommended**: `Sites.Selected` — grants zero access by default until an admin
    explicitly assigns `read` permission to the specific target SharePoint site(s):
    ```http
    POST https://graph.microsoft.com/v1.0/sites/{site_id}/permissions
    {
      "roles": ["read"],
      "grantedToIdentities": [{
        "application": { "id": "<client_id>", "displayName": "glpi-hive-reader" }
      }]
    }
    ```
  - **Alternative (broader)**: `Sites.Read.All` (read-only across all SharePoint sites;
    only use when `Sites.Selected` is not operationally feasible).
  - **Never grant** `Sites.ReadWrite.All` or `Files.ReadWrite.All`.
- **GLPI ACL mapping**: Each configured SharePoint source maps to explicit GLPI
  `entities_id`, `groups`, and `visibility` (`public`, `internal`, `private`).

---

## 3. File Shares (Local / NFS / SMB)

- **Mount options**: Mount shares strictly **read-only** with hardened flags:
  `ro,noexec,nosuid,nodev` (e.g. via systemd mount or autofs on the server host).
- **Service account**: Dedicated read-only SMB/AD or NFS account with access limited to
  the folders explicitly indexed.
- **Safety bounds**: `FileShareConnector` skips symlinks (preventing traversal outside
  `root_path`), enforces `max_file_bytes` (default 2 MiB), redacts secrets before
  indexing, and maps each directory to GLPI `(entities_id, groups, visibility)`.

---

## 4. n8n Workflows (Allowlisted & HITL-Gated)

- **Authentication**: Configure a dedicated webhook/MCP authentication header on n8n:
  - Bearer token (`Authorization: Bearer <token>`) and/or
  - Shared HMAC-SHA256 secret (`X-Hive-Signature-256: sha256=<hex>` verified by n8n
    before executing the workflow).
- **Explicit allowlist**: Every callable workflow must be registered in
  `tools.n8n_allowlist` with its endpoint, JSON parameter schema, GLPI
  `allowed_entities` / `allowed_profiles`, and risk level:
  - `read_only`: diagnostic/lookup workflows that may run automatically for authorized
    technicians.
  - `action`: remediation/provisioning workflows that **always** pause with
    `pending_approval` until a technician with `Access::RIGHT_APPROVE_ACTION` mints a
    GLPI `ApprovalToken` bound to `(ticket_id, tool_name, sha256(canonical_args))`.

---

## 5. Dynatrace (Strictly Read-Only Observability)

Dynatrace write/mutation operations are forbidden in code (`Config::validate()` and
`ToolSpec::new()` both reject non-`read_only` Dynatrace configs).

- **API v2 Token** (`Authorization: Api-Token <token>`):
  - Required scopes (strictly read-only):
    - `problems.read` (`/api/v2/problems`)
    - `entities.read` (`/api/v2/entities`)
    - `metrics.read` (`/api/v2/metrics/query`)
  - Do **not** grant `problems.write`, `settings.write`, or `DataExport` admin scopes.
- **Grail / Platform DQL OAuth2** (`/platform/storage/query/v1/query:execute`):
  - Required scopes (strictly read-only):
    - `storage:logs:read`
    - `storage:spans:read`
    - `storage:events:read`
  - `DynatraceExecutor` also validates that every DQL query starts with a read-only
    command (`fetch`, `timeseries`, or `data`).

---

## 6. Valkey, `glpi-realtime`, and `glpi-documentaliste`

### Valkey & `glpi-realtime`
- Disable the `default` Valkey user and authenticate `glpi-hive` as the dedicated
  **`rt-ai`** ACL user (see [deploy/examples/valkey-rt-ai.acl](../deploy/examples/valkey-rt-ai.acl)).
- Allowed namespaces:
  - `~ai:*` keys & `&ai:*` channels (job queues `ai:jobs`, `ai:jobs:dead`, smart-mail
    cache `ai:mail:summary:*`).
  - `~rt:d:*`, `~rt:dl:*` keys & `&rt:dc` channel (optional `glpi-realtime` v2 shared
    draft streaming).
- Explicitly **denied**: `rt:s:*` (WebSocket sessions) and `rt:g:*` (per-item access
  grants).
- Store the `rt-ai` password in GLPI's `valkey_password` setting (`Hooks::SECURED_CONFIGS`)
  and in the Rust server's `GLPI_HIVE_VALKEY__PASSWORD` environment variable.

### `glpi-documentaliste` (Optional, Local PHP, Zero Token)
- When `glpi-documentaliste` is installed in the same GLPI instance, `glpi-hive` calls
  `GlpiPlugin\Documentaliste\SensitiveContentDetector::redact()` directly in PHP —
  **zero API token, zero network egress**.
- If `glpi-documentaliste` is absent, both `plugin/src/MentionHook.php` and
  `server/src/acl.rs` automatically apply built-in secret redaction.
