# glpi-hive

AI assistant, enterprise document RAG, and intelligent mail notifications for **GLPI 11 and 12**.

- **GLPI plugin** (`plugin/`, key `hive`, namespace `GlpiPlugin\Hive`, PHP 8.2+): hooks,
  configuration, access control, and non-blocking job enqueueing.
- **Async AI worker** (`worker/`, Python 3.12+): hybrid OpenAI-compatible LLM client
  (on-premise + cloud), ACL-filtered RAG retrieval, external document connectors, and
  optional streaming into `glpi-realtime`.

## Key Features

### 1. Three Ticket Timeline Modes
1. **Shared draft mode** — streams tokens live into a shared draft via `glpi-realtime`
   (when installed); technicians review, edit, and click **Take over** before sending.
2. **`@IA` private followup mode** — mentioning `@IA` in a ticket triggers an automatic
   private followup with root-cause analysis, summary, or troubleshooting checklist.
3. **Copilot side panel** — interactive Q&A over the ticket and authorized company
   documents without polluting the timeline, with one-click **Insert into reply**.

### 2. Intelligent Email Notifications (Fail-Open)
- **Recipient-aware summaries**: clear, non-jargon status updates for requesters;
  technical context and similar resolved tickets for technicians.
- **Periodic digests**: SLA risk alerts, pending approvals, and recurring incident
  detection.
- **Always fail-open**: if the worker or LLM is slow or unavailable, GLPI sends its
  standard notification without delay.

### 3. Hybrid LLM Support
- Single OpenAI-compatible HTTP interface (`/v1/chat/completions`, `/v1/embeddings`).
- Run **on-premise models** (Ollama, vLLM, llama.cpp) and **cloud APIs** (Mistral,
  Azure OpenAI, OpenAI) simultaneously.
- Route requests by **entity** and **sensitivity** (e.g., force embeddings and private
  or sensitive tickets to local models).

### 4. Enterprise Document Connectors
1. **File shares (local / NFS / SMB)** — incremental hash/mtime indexing for PDF, DOCX,
   XLSX, PPTX, Markdown, and plain text.
2. **SharePoint Online** — read-only Microsoft Graph API (Entra ID app) with Graph Delta
   API incremental sync and site/library permission mapping to GLPI entities and groups.

### 5. Operational Tool Integrations (Allowlisted & Approval-Gated)
- **n8n workflows**: explicit allowlist registry of webhook or MCP-triggered workflows
  with JSON parameter schemas, GLPI entity/profile scope, and risk levels
  (`read_only` diagnostics vs `action` remediation/dev). Every `action` workflow
  requires explicit Human-in-the-Loop approval in GLPI before execution and writes a
  full audit trail on the ticket.
- **Dynatrace (read-only observability)**: API v2 (`/problems`, `/entities`,
  `/metrics/query`) and Grail DQL logs/traces via a scoped read-only API token so the
  assistant can correlate active problems, latency spikes, and error traces directly
  with open tickets.

### 6. Ecosystem Integrations (Optional, Fail-Open)
- **`glpi-realtime`**: dedicated restricted Valkey ACL user `rt-ai` (`rt:d:*`, `rt:dc`,
  `ai:*` only — never `rt:s:*` or `rt:g:*`) streams tokens through `glpi-realtime`'s
  Rust WebSocket server to authorized room subscribers.
- **`glpi-documentaliste`**: when installed, reuses local text extraction and OCR, and
  **always redacts secrets via `SensitiveContentDetector::redact()`** before indexing or
  sending attachment text to any LLM.

## Security Model

- **GLPI is the sole authority** on user identity, entities, groups, and ticket rights.
- **ACL before LLM**: every RAG chunk stores `entities_id`, `groups`, and `visibility`
  metadata and is filtered strictly before entering any LLM prompt.
- **Zero blocking LLM calls in PHP-FPM**: PHP enqueues jobs asynchronously and never
  waits on an LLM response during a web request.

## Documentation

- [Architecture](docs/architecture.md)
- [Security & Trust Model](docs/security.md)
- [Roadmap](docs/roadmap.md)

## Development Quickstart

```bash
# PHP syntax check and unit tests
php -l plugin/setup.php plugin/hook.php plugin/src/*.php
php plugin/tests/queue_test.php

# Python worker unit tests
python3 -m unittest discover -s worker/tests -v
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).
