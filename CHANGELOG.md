# Changelog

All notable changes to `glpi-hive` are documented in this file.

## [Unreleased]

### Added
- **Rust async AI server (`server/`)** (edition 2024, `#![forbid(unsafe_code)]`, `GPL-3.0-or-later`), replacing the initial Python worker scaffold:
  - `config.rs`: `figment` TOML + `GLPI_HIVE_SECTION__KEY` environment configuration with security invariant checks (Valkey `rt-ai`, `ai:*` queues, hybrid LLM profiles, routing policy, `glpi-realtime` bridge, n8n allowlist, mandatory read-only Dynatrace, and `[connectors]` sources).
  - `acl.rs`: RAG chunk ACL-before-LLM filter (`entities_id`, `groups`, `visibility`), hybrid local-only routing enforcement for private/restricted tickets and local-only entities, and built-in secret redaction.
  - `llm.rs`: async OpenAI-compatible HTTP/SSE client (`/v1/chat/completions` streaming & non-streaming, `/v1/embeddings`) backed by `reqwest` (`rustls-tls`) and `LlmRouter`.
  - `realtime_bridge.rs`: fail-open streaming into `glpi-realtime` v2 shared draft keys (`rt:d:{room}:followup:ai-{job_id}`, `rt:dl:{room}`, `rt:dc`) strictly within `rt-ai` Valkey ACL bounds.
  - `queue.rs` & `main.rs`: Valkey `ai:jobs` `BRPOP` consumer loop with `ai:jobs:dead` dead-letter list and `--config` / `--check` CLI.
  - `tools.rs`: allowlisted OpenAI tool-calling / MCP-ready `ToolRegistry` with JSON schema validation, GLPI entity/profile scoping, mandatory read-only Dynatrace API v2 + Grail DQL tools, GLPI HITL `ApprovalToken` binding (`ticket_id`, `tool_name`, `sha256(canonical_args)`) for n8n `action` workflows, and `AuditRecord`.
  - `rag.rs`: UTF-8 safe overlapping text chunker with mandatory pre-storage `acl::redact_secrets()`, pluggable `ChunkStore` trait + `InMemoryChunkStore` with JSON snapshot persistence, and hybrid BM25 + cosine similarity retrieval enforcing `acl::filter_chunks` before scoring.
  - `connectors/fileshare.rs`: incremental local/NFS/SMB directory scanner tracking `(path, mtime, sha256)` with deletion pruning, symlink skipping, file-size cap, and safe text/HTML extraction.
  - `connectors/sharepoint.rs`: read-only Microsoft Graph Delta API connector (`/sites/{site_id}/drives/{drive_id}/root/delta`) with Entra ID OAuth2 client-credentials token caching, `@odata.nextLink`/`@odata.deltaLink` pagination, deleted item pruning, and GLPI ACL mapping.
  - `tools_exec.rs`: live HTTP executors for Dynatrace (strictly read-only API v2 `GET` + Grail DQL) and n8n webhooks (optional Bearer + HMAC-SHA256 signature), invoked only after `ToolRegistry::authorize()` passes (including mandatory HITL `ApprovalToken` checks for `action` workflows), with bounded timeouts and response sizes.
  - `quota.rs`: per-entity and per-user daily FinOps request & token budget tracker (`QuotaTracker`) plus `(ticket_id, date_mod, audience)` `SummaryCache`.
  - `pipeline.rs`: end-to-end `JobPipeline` orchestrating quota checks, secret redaction, ACL-filtered RAG retrieval, hybrid LLM routing (SSE streaming to `RealtimeBridge` for `shared_draft`), bounded tool-calling loop (hard cap: max 5 iterations per job), self-service `ticket.deflect` public-only deflection, and summary caching.
  - `storm.rs`: rolling time-window per-entity ticket storm / major incident detector with automatic read-only Dynatrace problem correlation emitting structured `MajorIncidentAlert` payloads for `ai:alerts` / `glpi-realtime`.
  - `triage.rs`: auto-triage suggestion engine combining ticket text + `glpi-documentaliste` OCR description and ACL-filtered RAG retrieval of similar resolved tickets.
  - `kb_draft.rs`: redacted `KnowbaseItemDraft` generator scrubbing credentials and emails via `acl::redact_secrets()`.
- **GLPI PHP plugin (`plugin/`)**:
  - `src/Config.php` + `front/config.php` (`Hooks::CONFIG_PAGE`, `Hooks::SECURED_CONFIGS`).
  - `src/Access.php` + `src/ProfileTab.php` (`plugin_hive` profile rights & authoritative GLPI session scope).
  - `src/MentionHook.php` (`@IA` detection + `glpi-documentaliste` `SensitiveContentDetector::redact()` integration with built-in fallback) and `JobQueue::fromConfig()`.
  - `src/SmartMail.php`: fail-open Valkey summary cache lookup (`ai:mail:summary:*`) with strict latency budget and async warming on miss for `QueuedNotification` / `ITEM_GET_DATA` hooks.
  - `src/FinOps.php` + `front/finops.php`: FinOps & Adoption dashboard reading `ai:finops:snapshot` (per-entity/model token usage, estimated cost, draft acceptance rate, tool execution stats), fail-open.
  - `ajax/ask.php` & `ajax/deflect.php`: session/CSRF/rights-gated, fail-open non-blocking endpoints (with `deflect.php` forcing public-only requester scope).
  - PHP unit tests (`plugin/tests/{access,config,finops,mention_hook,queue,smart_mail}_test.php`).
