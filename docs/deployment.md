# Production Deployment Guide

This guide covers deploying the `glpi-hive` Rust async AI server and GLPI plugin in
production using either a hardened rootless container (`server/Containerfile`) or a
hardened systemd service (`deploy/glpi-hive.service`).

## 1. Container Deployment (`server/Containerfile`)

The multi-stage `server/Containerfile` compiles `glpi-hive` with `--release --locked`
and copies the stripped static binary into `gcr.io/distroless/cc-debian12:nonroot`
(`UID/GID 65532`, no shell, no package manager, read-only root filesystem friendly,
exposing non-privileged port `8082`).

### Build

```bash
podman build -f server/Containerfile -t glpi-hive:latest server/
```

### Run (Hardened Rootless Podman)

```bash
podman run -d \
  --name glpi-hive \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --publish 127.0.0.1:8082:8082 \
  --volume /etc/glpi-hive/config.toml:/etc/glpi-hive/config.toml:ro,Z \
  --env-file /etc/glpi-hive/env \
  glpi-hive:latest \
  --config /etc/glpi-hive/config.toml
```

Validate configuration before starting the container:

```bash
podman run --rm \
  --read-only \
  --cap-drop=ALL \
  --volume /etc/glpi-hive/config.toml:/etc/glpi-hive/config.toml:ro,Z \
  --env-file /etc/glpi-hive/env \
  glpi-hive:latest \
  --config /etc/glpi-hive/config.toml --check
```

## 2. Hardened Systemd Deployment (`deploy/glpi-hive.service`)

1. Download the release tarball for your architecture (`x86_64` or `aarch64`), verify its
   checksum against `SHA256SUMS`, and install the binary:
   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   install -m 0755 glpi-hive /usr/local/bin/glpi-hive
   ```
2. Install the example configuration and create a root-only environment file for secrets:
   ```bash
   install -d -m 0750 /etc/glpi-hive
   install -m 0644 deploy/config.example.toml /etc/glpi-hive/config.toml
   install -m 0600 /dev/null /etc/glpi-hive/env
   ```
   Put secrets in `/etc/glpi-hive/env` (never in `config.toml` or the unit file):
   ```ini
   GLPI_HIVE_VALKEY__PASSWORD=replace-with-strong-rt-ai-password
   ```
3. Install and enable the hardened unit (`DynamicUser=yes`, `ProtectSystem=strict`,
   `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=`,
   `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`):
   ```bash
   install -m 0644 deploy/glpi-hive.service /etc/systemd/system/glpi-hive.service
   systemctl daemon-reload
   systemctl enable --now glpi-hive.service
   systemctl status glpi-hive.service
   ```

`ExecStartPre` runs `glpi-hive --config /etc/glpi-hive/config.toml --check` so invalid
configurations or ACL boundary violations are rejected before startup.

## 3. Sovereign Local-Only Ollama vs Hybrid Cloud Routing

`glpi-hive` speaks a single OpenAI-compatible HTTP/SSE protocol (`/v1/chat/completions`,
`/v1/embeddings`) and supports both sovereign on-premise and hybrid cloud deployments.

### Sovereign / Local-Only Mode (Ollama / vLLM / llama.cpp)

For air-gapped or strict data-sovereignty environments:

- Keep only local profiles in `[llm.profiles]` (e.g., `local_chat` and `local_embed`
  pointing to `http://127.0.0.1:11434/v1` for Ollama or an internal vLLM instance).
- Keep `[routing]` defaults:
  ```toml
  [routing]
  default_chat_profile = "local_chat"
  default_embedding_profile = "local_embed"
  force_local_for_embeddings = true
  force_local_for_restricted = true
  local_only_entities = [0]
  ```
- **Circuit breaker behavior**: when `sovereign_only = true` and the local provider's
  circuit breaker transitions to `Open` after consecutive upstream failures, `glpi-hive`
  **fails closed** (returns a `sovereign_blocked` status and never fails over to a cloud
  provider). GLPI itself remains fail-open and unaffected.

### Hybrid Cloud Routing

To offload non-sensitive public/general requests to a cloud provider (Mistral, Azure
OpenAI, OpenAI) while keeping embeddings and sensitive entities on-premise:

1. Add a cloud profile (`is_local = false`) in `config.toml` and pass its API key via
   `/etc/glpi-hive/env` (`GLPI_HIVE_LLM__PROFILES__CLOUD_CHAT__API_KEY`).
2. Keep `force_local_for_embeddings = true` and `force_local_for_restricted = true`.
3. List sensitive GLPI entity IDs in `local_only_entities = [1, 4, 12]`.
4. When `sovereign_only = false` for a request and the local provider's circuit is `Open`,
   the circuit breaker can route that request to the configured cloud fallback while
   sensitive entities continue to stay strictly local.

## 4. Valkey & TLS Hardening

`glpi-hive` relies on a dedicated, least-privilege Valkey ACL user (`rt-ai`) defined in
[`deploy/examples/valkey-rt-ai.acl`](../deploy/examples/valkey-rt-ai.acl):

- **Allowed keyspaces**: `~ai:*` (job queue, server state, copilot streams) and `~rt:d:*`,
  `~rt:dl:*` (optional `glpi-realtime` shared drafts).
- **Allowed pub/sub channels**: `&ai:*` and `&rt:dc`.
- **Explicitly denied**: `rt:s:*` (WebSocket sessions) and `rt:g:*` (per-item access
  grants). Even a compromised AI server cannot forge GLPI sessions or grants.
- **Password storage**: hash the `rt-ai` password with SHA-256 (`printf '%s' 'secret' | sha256sum`)
  and store `#<sha256-hex>` in the Valkey ACL file. Pass the password to `glpi-hive` via
  `GLPI_HIVE_VALKEY__PASSWORD` and store it in GLPI's plugin configuration (encrypted via
  `Hooks::SECURED_CONFIGS`).
- **Transport security**:
  - **Same host**: prefer a Unix domain socket (`redis-unix:///run/valkey/valkey.sock?db=6`,
    socket path under 108 bytes) with group-restricted permissions.
  - **Over a network**: enable Valkey TLS (`tls-port 6380`, `port 0`) and configure
    `url = "rediss://valkey.internal:6380/6"` in `config.toml` (or `GLPI_HIVE_VALKEY__URL`).

## 5. `glpi-realtime` SSE & Shared Draft Bridge Wiring

When `glpi-realtime` (v2) is installed on the same GLPI and Valkey stack, `glpi-hive` can
stream tokens live into shared ticket drafts while technicians review and take over:

1. Ensure Valkey loads `deploy/examples/valkey-rt-ai.acl` (granting `rt-ai` access to
   `~rt:d:*`, `~rt:dl:*`, and `&rt:dc` only).
2. Enable the bridge in `config.toml`:
   ```toml
   [realtime]
   enabled = true
   draft_ttl_secs = 1800
   bot_user_id = 0
   bot_name = "Hive AI"
   ```
3. `glpi-hive` writes streaming chunks (`status = "streaming"`) and final drafts
   (`status = "ready"`) to `rt:d:{room}:followup:ai-{job_id}`, registers the draft ID in
   `rt:dl:{room}`, and publishes a notification on `rt:dc` so `glpi-realtime` fans it out
   over WebSocket to authorized subscribers.
4. In the browser, the native Tabler Copilot panel (`front/copilot.php`) uses SSE
   streaming (`ajax/ask.php`) with automatic JSON polling fallback when SSE or
   `glpi-realtime` is unavailable. Both paths are strictly fail-open.

## 6. Prometheus `/metrics` Scraping

`glpi-hive` exposes a lightweight Prometheus text exposition endpoint (`0.0.4`) on
`/metrics` and a liveness probe on `/healthz` (default container port `8082`). Bind the
metrics listener to loopback or an internal observability VLAN — never expose `/metrics`
directly to the public internet.

### Exported Metrics

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `hive_requests_total` | Counter | `provider`, `status` | Total LLM/pipeline requests by provider and outcome (`ok`, `error`, `sovereign_blocked`) |
| `hive_cache_hits_total` | Counter | — | Total ACL-scoped prompt cache hits |
| `hive_cache_misses_total` | Counter | — | Total ACL-scoped prompt cache misses |
| `hive_secrets_redacted_total` | Counter | — | Total secrets redacted before RAG indexing or LLM submission |
| `hive_hitl_approvals_total` | Counter | `decision` | Human-in-the-Loop tool approval decisions (`approved`, `rejected`, `pending`) |
| `hive_circuit_breaker_state` | Gauge | `provider` | Provider circuit breaker state (`0=closed`, `1=half_open`, `2=open`) |
| `hive_request_duration_seconds` | Histogram | `le` | Request processing latency histogram (`_bucket`, `_sum`, `_count`) |

### Sample Prometheus Scrape Config

```yaml
scrape_configs:
  - job_name: glpi-hive
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:8082"]
```

### Recommended Alerting Signals

- `hive_circuit_breaker_state == 2` for `> 2m`: upstream LLM provider circuit is open.
- `increase(hive_requests_total{status="sovereign_blocked"}[5m]) > 0`: local sovereign
  model unavailable; sensitive requests failed closed as designed.
- `increase(hive_secrets_redacted_total[1h])`: spike may indicate credentials being pasted
  into tickets or indexed shares.
