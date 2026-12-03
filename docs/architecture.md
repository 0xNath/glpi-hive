# Architecture

`glpi-hive` separates synchronous GLPI request handling (PHP) from asynchronous AI
inference and document indexing (Python), connected by a Valkey job queue.

## High-Level Topology

```
+-------------------------------------------------------------------+
| GLPI 11 / 12 (PHP-FPM)                                            |
|   plugin/ (key: hive, namespace: GlpiPlugin\Hive)                 |
|   - Auth, entity/group/visibility resolution                      |
|   - Hooks (@IA mention, mail notification, ticket copilot API)    |
|   - Optional glpi-documentaliste extraction + secret redaction    |
|   - Non-blocking JobQueue -> Valkey (ai:queue:*)                  |
+-------------------------------+-----------------------------------+
                                |
                                v  Valkey (dedicated ACLs)
+-------------------------------------------------------------------+
| Async AI Worker (worker/, Python 3.12+)                           |
|   - Queue consumer (ai:queue:*)                                   |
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
  autoloader for `GlpiPlugin\Hive\`, secured config keys, and wraps all runtime hook
  registration in a fail-open `try { ... } catch (\Throwable)`.
- **`hook.php`**: install/uninstall lifecycle hooks and GLPI event hooks.
- **`src/Config.php`**: reads/writes plugin configuration in GLPI's `plugin:hive`
  context (Valkey connection, enabled modes, sensitivity routing hints, fail-open
  timeouts).
- **`src/JobQueue.php`**: builds normalized job envelopes carrying GLPI-verified
  `caller_scope` (`user_id`, `entities`, `groups`, `can_see_private`) and pushes them
  non-blockingly to Valkey (`ai:queue:<priority>`). If Valkey is unreachable, returns
  `false` and logs without throwing.

### 2. Async Worker (`worker/`)
- **`config.py`**: loads worker configuration (Valkey URL/credentials, LLM profiles,
  routing policy, connector schedules).
- **`llm.py`**: unified OpenAI-compatible HTTP client (`/v1/chat/completions` and
  `/v1/embeddings`) with profile-based routing:
  - Routes by `entity_id` and `sensitivity` (`public`, `internal`, `restricted`).
  - Defaults embeddings and `restricted` / private ticket payloads to local on-premise
    providers.
- **`acl.py`**: mandatory pre-LLM access control gate. Evaluates every candidate RAG
  chunk (`entities_id`, `groups`, `visibility`) against the GLPI-stamped `AccessScope`
  before any chunk text is included in a prompt.
- **`queue.py`**: consumes jobs from `ai:queue:*`, dispatches handlers, writes results
  back to GLPI (or streams tokens to `glpi-realtime`), and records dead-letter entries on
  unrecoverable failure.
- **`tools.py`**: unified OpenAI tool-calling / MCP-ready registry with strict
  allowlisting, JSON schema validation, GLPI entity/profile scoping, and Human-in-the-Loop
  approval gating:
  - **n8n**: allowlisted workflows (webhook or MCP trigger) tagged as `read_only`
    (diagnostics/troubleshooting) or `action` (remediation/dev). `action` calls return
    `pending_approval` until a technician explicitly approves the exact tool + argument
    hash in GLPI, and every call emits a ticket audit record.
  - **Dynatrace**: strictly `read_only` observability tools over API v2 (`/problems`,
    `/entities`, `/metrics/query`) and Grail DQL (logs/traces) using a scoped read-only
    API token to correlate active problems and telemetry with tickets.

## Three Timeline Modes

1. **Shared Draft Mode (with `glpi-realtime`)**
   - Technician triggers AI draft generation on a ticket.
   - PHP enqueues a `ticket.draft` job with the technician's `AccessScope`.
   - Worker retrieves ACL-filtered context, streams tokens from the routed LLM, and
     publishes draft updates via Valkey (`rt:d:*` / `rt:dc`) using the `rt-ai` ACL user.
   - `glpi-realtime`'s Rust WebSocket server fans out updates to authorized room
     subscribers; the technician reviews and clicks **Take over** to own and send.
2. **`@IA` Private Followup Mode**
   - A followup or task mentioning `@IA` enqueues a `ticket.mention` job.
   - Worker generates a structured private followup (summary, hypotheses, checklist) and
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
- **Periodic digests**: scheduled worker jobs aggregate SLA risks, pending approvals,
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
