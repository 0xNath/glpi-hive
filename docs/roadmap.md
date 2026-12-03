# Roadmap

Milestones are broken down into small, self-contained tasks suitable for independent
pull requests. Every task must include unit/integration tests and preserve the security
and fail-open invariants in [docs/security.md](security.md).

---

## Milestone 1 — MVP: Async Core (Rust + PHP), Hybrid LLM & `@IA` Private Followup

Goal: end-to-end `@IA` private followup on tickets with hybrid LLM routing and zero
blocking calls in PHP-FPM.

- **M1.1 — Plugin config UI, profile rights & secured credentials**: admin config page
  in GLPI (`front/config.php`, `Hooks::CONFIG_PAGE`), profile rights (`Access`,
  `ProfileTab`), and secrets registered in `Hooks::SECURED_CONFIGS`.
- **M1.2 — Valkey queue transport (PHP + Rust)**: wire `GlpiPlugin\Hive\JobQueue` to
  `phpredis` (fail-open, bounded timeout) and `server/src/queue.rs` to `fred` (`ai:jobs`
  `BRPOP` consumer loop with `ai:jobs:dead` dead-letter list).
- **M1.3 — OpenAI-compatible HTTP/SSE client (Rust)**: implement async streaming &
  non-streaming `/v1/chat/completions` and `/v1/embeddings` in `server/src/llm.rs` with
  entity/sensitivity routing (local vs cloud).
- **M1.4 — `@IA` mention hook, secret redaction & AJAX endpoint**: detect `@IA` in
  ticket followups (`MentionHook`), redact secrets via `glpi-documentaliste` with
  built-in fallback, expose fail-open `ajax/ask.php`, and post generated private
  followups via GLPI internal API.
- **M1.5 — Integration tests & local compose stack**: verify Rust `cargo fmt`/`clippy`/
  `test` (with local mock TCP SSE server) and PHP lint/unit tests in CI.

---

## Milestone 2 — Enterprise RAG & Security Pipeline

Goal: ACL-filtered retrieval over GLPI tickets, attachments, and file shares.

- **M2.1 — Vector & hybrid index backend** *(in progress — `server/src/rag.rs`)*:
  pluggable `ChunkStore` trait, `InMemoryChunkStore` with JSON snapshot persistence,
  overlapping chunker with mandatory `acl::redact_secrets()`, and hybrid BM25 + cosine
  similarity retrieval strictly applying `acl::filter_chunks` before scoring (Qdrant /
  pgvector backends plug into `ChunkStore` next).
- **M2.2 — `glpi-documentaliste` bridge & secret redaction** *(implemented in
  `plugin/src/MentionHook.php` and `server/src/acl.rs`)*: detect when
  `glpi-documentaliste` is active, reuse its text extraction/OCR, and enforce
  `SensitiveContentDetector::redact()` before indexing or LLM calls; keep built-in
  fallback redaction when not installed.
- **M2.3 — Ticket & Knowledge Base indexer**: incremental indexing of resolved tickets
  and GLPI KB articles with entity/group/visibility metadata.
- **M2.4 — File share connector (local / NFS / SMB)** *(implemented in
  `server/src/connectors/fileshare.rs`)*: incremental scanner using
  `(path, mtime, sha256)`, deletion pruning, symlink protection, size cap, safe text /
  HTML extraction, and directory permission mapping to GLPI entities/groups (PDF/Office
  parsers follow via `glpi-documentaliste` / local extractors).
- **M2.5 — ACL regression test suite** *(implemented in `server/src/acl.rs`,
  `server/src/rag.rs`, and `server/src/connectors/*`)*: adversarial tests proving
  cross-entity, cross-group, and private-visibility chunks can never leak into prompts.

---

## Milestone 3 — `glpi-realtime` Shared Drafts & Copilot Side Panel

Goal: live streaming UX for technicians without timeline pollution.

- **M3.1 — `glpi-realtime` streaming publisher (`rt-ai`)**: stream LLM tokens into
  `rt:d:{room}:followup:ai-{job_id}`, `rt:dl:{room}`, and `rt:dc` via
  `server/src/realtime_bridge.rs`, with cancel/abort support and fail-open fallback when
  `glpi-realtime` is absent.
- **M3.2 — Shared draft "Generate AI draft" & "Take over" UX**: ticket UI trigger that
  enqueues `ticket.draft`, displays live streamed draft, and lets a technician take over
  and send.
- **M3.3 — Copilot side panel**: TypeScript/JS panel on ticket pages for multi-turn Q&A
  over ticket + authorized RAG docs, with citations and **Insert into reply**.

---

## Milestone 4 — Intelligent Email Notifications & Digests

Goal: recipient-aware mail enrichment and proactive digests, strictly fail-open.

- **M4.1 — Recipient-aware notification hook** *(core implemented in
  `plugin/src/SmartMail.php`, `server/src/quota.rs`, and `server/src/pipeline.rs`)*:
  fetch cached AI summaries keyed by `(ticket_id, date_mod, audience)` within a strict
  latency budget (`smart_mail_budget_ms`), warming asynchronously on miss and falling back
  immediately to standard GLPI emails on timeout or Valkey error.
- **M4.2 — Periodic digest scheduler**: server jobs generating per-entity/per-group
  digests for SLA alerts, pending approvals, and recurring incident detection.
- **M4.3 — Notification fail-open chaos tests** *(unit tests in
  `plugin/tests/smart_mail_test.php`)*: verify standard GLPI emails are sent unchanged
  when Valkey, the Rust server, or LLM times out or returns errors.

---

## Milestone 5 — SharePoint Online, Operational Tools (n8n & Dynatrace) & Hardening

Goal: Microsoft 365 document sync, approval-gated operational tools, and production
operations tooling.

- **M5.1 — SharePoint Online connector** *(implemented in
  `server/src/connectors/sharepoint.rs`)*: read-only Entra ID app (Microsoft Graph API),
  OAuth2 client-credentials token caching, Graph Delta API incremental sync
  (`/sites/{site_id}/drives/{drive_id}/root/delta`), deleted item pruning, and
  site/library permission mapping to GLPI entities and groups.
- **M5.2 — Dynatrace read-only observability tools**: wire HTTP clients for API v2
  (`/problems`, `/entities`, `/metrics/query`) and Grail DQL logs/traces into
  `server/src/tools.rs`, correlating active incidents/latency/errors during ticket
  troubleshooting.
- **M5.3 — n8n allowlist & GLPI HITL approval workflow**: admin UI for allowlisted n8n
  workflows (webhook / MCP trigger, JSON schema, entity/profile scope, `read_only` vs
  `action`), GLPI approval widget minting bound `ApprovalToken`s, and automatic ticket
  audit logging.
- **M5.4 — Observability & audit trail**: Prometheus metrics (latency, token usage,
  routing decisions, tool invocations, fail-open counts), structured audit logs of RAG
  sources and tools used per answer.
- **M5.5 — Packaging, upgrade tests & e2e matrix**: GLPI 11 & 12 disposable e2e tests,
  static Rust release binaries / OCI image, and administrator runbooks.
