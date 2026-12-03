# Architecture

`glpi-hive` separates synchronous GLPI request handling (PHP) from asynchronous AI
inference, RAG retrieval, and operational tool calling (Rust), connected by a Valkey
job queue.

## High-Level Topology

```
+-------------------------------------------------------------------+
| GLPI 11 / 12 (PHP-FPM)                                            |
|   plugin/ (key: hive, namespace: GlpiPlugin\Hive)                 |
|   - Auth, entity/group/visibility resolution (src/Access.php)     |
|   - Hooks (@IA mention, config UI, profile tab, ajax/ask.php)     |
|   - Optional glpi-documentaliste extraction + secret redaction    |
|   - Non-blocking JobQueue -> Valkey (ai:jobs / ai:queue:*)        |
+-------------------------------+-----------------------------------+
                                |
                                v  Valkey (dedicated rt-ai ACL)
+-------------------------------------------------------------------+
| Async AI Server (server/, Rust edition 2024, forbid(unsafe_code)) |
|   - Queue consumer (ai:jobs, dead-letter ai:jobs:dead)            |
|   - ACL filter (entities_id, groups, visibility) BEFORE LLM       |
|   - Hybrid LLM router (on-prem Ollama/vLLM + cloud OpenAI/Mistral)|
|   - Document connectors (File shares, SharePoint Online)          |
|   - Tool-calling / MCP layer (n8n allowlist + Dynatrace RO)       |
|   - Optional glpi-realtime draft streaming (rt-ai ACL)            |
+-------------------------------+-----------------------------------+
                                |
          +---------------------+---------------------+
          v                                           v
  On-Premise LLM / Embeddings                Cloud LLM APIs
  (Ollama, vLLM, llama.cpp)                  (Mistral, Azure OpenAI, OpenAI)
```

## Core Components

### 1. GLPI Plugin (`plugin/`)
- **`setup.php`**: declares plugin metadata (GLPI 11.0.0–12.0.99, PHP ≥ 8.2), PSR-4
  autoloader for `GlpiPlugin\Hive\`, `Hooks::SECURED_CONFIGS`, `Hooks::CONFIG_PAGE`,
  `ProfileTab`, and wraps all runtime hook registration in a fail-open
  `try { ... } catch (\Throwable)`.
- **`hook.php`**: install/uninstall lifecycle hooks and GLPI event hooks.
- **`src/Config.php`** & **`front/config.php`**: reads/writes plugin configuration in
  GLPI's `plugin:hive` context (Valkey connection, queue key, enabled modes, sensitivity
  routing hints, fail-open timeouts).
- **`src/Access.php`** & **`src/ProfileTab.php`**: authoritative GLPI session & profile
  rights (`plugin_hive`) and caller scope resolution (`user_id`, `entities`, `groups`,
  `can_see_private`, `is_technician`, `profiles`).
- **`src/MentionHook.php`**: detects `@IA` mentions in ticket followups, redacts secrets
  via `glpi-documentaliste`'s `SensitiveContentDetector::redact()` (with built-in
  fallback), and enqueues `ticket.mention` jobs fail-open.
- **`ajax/ask.php`**: session/CSRF/rights-gated non-blocking endpoint for Copilot and
  shared draft requests.
- **`src/JobQueue.php`**: builds normalized job envelopes carrying GLPI-verified
  `caller_scope` and pushes them non-blockingly to Valkey. If Valkey is unreachable,
  returns `false` and logs without throwing.

### 2. Async AI Server (`server/`, Rust)
- **`src/main.rs`**: CLI entrypoint (`--config <path>`, `--check`), structured tracing,
  Valkey `fred` client initialization, and graceful shutdown.
- **`src/config.rs`**: `figment` TOML + `GLPI_HIVE_SECTION__KEY` environment
  configuration (Valkey `rt-ai`, LLM profiles, hybrid routing policy, `glpi-realtime`
  bridge, n8n allowlist, Dynatrace read-only config) with invariant validation.
- **`src/acl.rs`**: mandatory pre-LLM access control gate (`filter_chunks`), hybrid
  local-only routing enforcement (`must_route_locally`), and defense-in-depth secret
  redaction (`redact_secrets`).
- **`src/llm.rs`**: async OpenAI-compatible HTTP/SSE client (`/v1/chat/completions`
  streaming & non-streaming, `/v1/embeddings`) backed by `reqwest` (`rustls-tls`) and
  sensitivity/entity-aware `LlmRouter`.
- **`src/realtime_bridge.rs`**: fail-open streaming publisher into `glpi-realtime` v2
  shared draft keys (`rt:d:{room}:followup:ai-{job_id}`, `rt:dl:{room}`, `rt:dc`) using
  only `rt-ai` ACL keys.
- **`src/queue.rs`**: `JobEnvelope` decoding, `JobDispatcher`, and Valkey `BRPOP`
  consumer loop on `ai:jobs` with dead-letter fallback (`ai:jobs:dead`).
- **`src/tools.rs`**: unified OpenAI tool-calling / MCP-ready `ToolRegistry` with strict
  allowlisting, JSON schema validation, GLPI entity/profile scoping, mandatory
  `read_only` enforcement for Dynatrace API v2 + Grail DQL, and GLPI Human-in-the-Loop
  `ApprovalToken` binding (`ticket_id`, `tool_name`, `sha256(canonical_args)`) for n8n
  `action` workflows.

## Three Timeline Modes

1. **Shared Draft Mode (with `glpi-realtime`)**
   - Technician triggers AI draft generation on a ticket.
   - PHP enqueues a `ticket.draft` job with the technician's `AccessScope`.
   - The Rust server retrieves ACL-filtered context, streams SSE tokens from the routed
     LLM, and publishes draft updates via Valkey (`rt:d:*`, `rt:dl:*`, `rt:dc`) using
     the `rt-ai` ACL user.
   - `glpi-realtime`'s Rust WebSocket server fans out updates to authorized room
     subscribers; the technician reviews and clicks **Take over** to own and send.
2. **`@IA` Private Followup Mode**
   - A followup or task mentioning `@IA` enqueues a `ticket.mention` job.
   - Server generates a structured private followup (summary, hypotheses, checklist) and
     posts it back as a private followup attributed to the configured AI bot user.
3. **Copilot Side Panel**
   - Interactive Q&A session scoped to the current ticket plus authorized company docs.
   - Responses are kept out of the ticket timeline; the technician can click **Insert
     into reply** to copy a refined answer into the reply editor.

## Intelligent Mail Notifications

- **Per-event enrichment**: on ticket notification events, PHP checks a short, bounded
  cache/budget. If an AI summary is available within the configured latency budget, it is
  injected according to recipient role (plain language for requesters, technical context
  + similar resolved tickets for technicians). Otherwise GLPI sends its standard mail
  immediately (**fail-open**).
- **Periodic digests**: scheduled server jobs aggregate SLA risks, pending approvals,
  and recurring incident clusters per entity/group and dispatch digest emails.

## Document Connectors & RAG Ingestion

1. **File shares (local / NFS / SMB)**
   - Periodic scanner tracks `(path, mtime, sha256)` for incremental indexing.
   - Supported formats: PDF, DOCX, XLSX, PPTX, MD, TXT.
   - Directory-to-GLPI mapping assigns `entities_id`, `groups`, and `visibility` to every
     produced chunk.
2. **SharePoint Online**
   - Read-only Entra ID application using Microsoft Graph API.
   - Incremental sync via Graph Delta API (`/drives/{id}/root/delta`).
   - Maps SharePoint site/library permissions to GLPI entities and groups.
3. **GLPI Attachments (with `glpi-documentaliste`)**
   - When `glpi-documentaliste` is installed, `glpi-hive` reuses its extracted text/OCR
     pipeline and runs `SensitiveContentDetector::redact()` unconditionally before
     indexing or LLM prompting.
