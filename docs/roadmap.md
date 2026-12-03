# Roadmap

Milestones are broken down into small, self-contained tasks suitable for independent
pull requests. Every task must include unit/integration tests and preserve the security
and fail-open invariants in [docs/security.md](security.md).

---

## Milestone 1 — MVP: Async Core, Hybrid LLM & `@IA` Private Followup

Goal: end-to-end `@IA` private followup on tickets with hybrid LLM routing and zero
blocking calls in PHP-FPM.

- **M1.1 — Plugin config UI & secured credentials**: admin config page in GLPI for
  Valkey connection, `ai` queue prefix, default LLM profile hints, and enabled modes;
  register secrets in `Hooks::SECURED_CONFIGS`.
- **M1.2 — Valkey queue transport (PHP + Python)**: wire `GlpiPlugin\Hive\JobQueue` to
  `phpredis` (fail-open, bounded timeout) and `glpi_hive.queue` to `redis-py` / `valkey`
  with consumer loop, retries, and dead-letter list.
- **M1.3 — OpenAI-compatible HTTP client**: implement async HTTP calls in
  `glpi_hive.llm` (`/v1/chat/completions`, `/v1/embeddings`) with timeouts, retries,
  and entity/sensitivity routing (local vs cloud).
- **M1.4 — `@IA` mention hook & private followup writer**: detect `@IA` in ticket
  followups/tasks, enqueue `ticket.mention` with GLPI-verified `AccessScope` and ticket
  context, and post the generated private followup via GLPI internal API.
- **M1.5 — Integration tests & local compose stack**: verify full PHP -> Valkey ->
  Python -> mock OpenAI server loop in CI.

---

## Milestone 2 — Enterprise RAG & Security Pipeline

Goal: ACL-filtered retrieval over GLPI tickets, attachments, and file shares.

- **M2.1 — Vector & hybrid index backend**: pluggable store (e.g., Qdrant or pgvector /
  SQLite-vec for small deployments) storing chunk text, embeddings, and mandatory ACL
  metadata (`entities_id`, `groups`, `visibility`, `source_ref`).
- **M2.2 — `glpi-documentaliste` bridge & secret redaction**: detect when
  `glpi-documentaliste` is active, reuse its text extraction/OCR, and enforce
  `SensitiveContentDetector::redact()` before indexing or LLM calls; add fallback
  redaction when not installed.
- **M2.3 — Ticket & Knowledge Base indexer**: incremental indexing of resolved tickets
  and GLPI KB articles with entity/group/visibility metadata.
- **M2.4 — File share connector (local / NFS / SMB)**: incremental scanner using
  `(path, mtime, sha256)`, parsers for PDF, DOCX, XLSX, PPTX, MD, TXT, and directory
  permission mapping to GLPI entities/groups.
- **M2.5 — ACL regression test suite**: adversarial tests proving cross-entity,
  cross-group, and private-visibility chunks can never leak into prompts.

---

## Milestone 3 — `glpi-realtime` Shared Drafts & Copilot Side Panel

Goal: live streaming UX for technicians without timeline pollution.

- **M3.1 — `glpi-realtime` streaming publisher (`rt-ai`)**: stream LLM tokens into
  `rt:d:*` / `rt:dc` using the restricted `rt-ai` Valkey ACL user, with cancel/abort
  support and graceful fallback when `glpi-realtime` is absent.
- **M3.2 — Shared draft "Generate AI draft" & "Take over" UX**: ticket UI trigger that
  enqueues `ticket.draft`, displays live streamed draft, and lets a technician take over
  and send.
- **M3.3 — Copilot side panel**: TypeScript/JS panel on ticket pages for multi-turn Q&A
  over ticket + authorized RAG docs, with citations and **Insert into reply**.

---

## Milestone 4 — Intelligent Email Notifications & Digests

Goal: recipient-aware mail enrichment and proactive digests, strictly fail-open.

- **M4.1 — Recipient-aware notification hook**: hook GLPI notification rendering to
  inject plain-language requester summaries or technical context + similar resolved
  tickets for technicians, with strict latency budget and immediate fail-open fallback.
- **M4.2 — Periodic digest scheduler**: worker jobs generating per-entity/per-group
  digests for SLA alerts, pending approvals, and recurring incident detection.
- **M4.3 — Notification fail-open chaos tests**: verify standard GLPI emails are sent
  unchanged when Valkey, worker, or LLM times out or returns errors.

---

## Milestone 5 — SharePoint Online, Operational Tools (n8n & Dynatrace) & Hardening

Goal: Microsoft 365 document sync, approval-gated operational tools, and production
operations tooling.

- **M5.1 — SharePoint Online connector**: read-only Entra ID app (Microsoft Graph API),
  Graph Delta API incremental sync, and site/library permission mapping to GLPI entities
  and groups.
- **M5.2 — Dynatrace read-only observability tools**: wire HTTP clients for API v2
  (`/problems`, `/entities`, `/metrics/query`) and Grail DQL logs/traces into
  `glpi_hive.tools`, correlating active incidents/latency/errors during ticket
  troubleshooting.
- **M5.3 — n8n allowlist & GLPI HITL approval workflow**: admin UI for allowlisted n8n
  workflows (webhook / MCP trigger, JSON schema, entity/profile scope, `read_only` vs
  `action`), GLPI approval widget minting bound `ApprovalToken`s, and automatic ticket
  audit logging.
- **M5.4 — Observability & audit trail**: Prometheus metrics (latency, token usage,
  routing decisions, tool invocations, fail-open counts), structured audit logs of RAG
  sources and tools used per answer.
- **M5.5 — Packaging, upgrade tests & e2e matrix**: GLPI 11 & 12 disposable e2e tests,
  release packaging, and administrator runbooks.
