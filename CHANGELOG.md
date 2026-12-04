# Changelog

All notable changes to `glpi-hive` are documented in this file.

## [Unreleased]

## [0.3.1] - 2026-12-04

### Added
- **Production Packaging & Release Automation**:
  - Multi-stage rootless `Containerfile` (Rust builder + distroless/minimal runtime) and hardened `deploy/glpi-hive.service` systemd unit with strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, capability drops).
  - Automated `.github/workflows/release.yml` building `x86_64` and `aarch64` server tarballs, the GLPI plugin archive, `SHA256SUMS`, and GitHub Releases on `v*` tags.
  - Static `security-and-csp` CI gate in `.github/workflows/ci.yml` enforcing PHP/JS syntax checks, strict-CSP compliance (zero inline scripts/styles/handlers), dangerous-sink blocking, and GLPI 12 hook/asset-path compliance.
- **Default Super-Admin Rights & Documentation**:
  - Grant default Super-Admin profile rights on plugin installation and added live GLPI 12 screenshots and deployment guide.

### Fixed
- **Transparent `GLPIKey::decrypt()` for `Hooks::SECURED_CONFIGS` (`plugin/src/Config.php`)**:
  - `Config::all()` now transparently decrypts keys declared in `Config::SECURED_KEYS` (`valkey_password`) via `\GLPIKey::decrypt()` when stored encrypted at rest by GLPI, while falling back safely to plaintext for legacy/test values.
  - Confirmed `plugin/front/config.php` never echoes decrypted secrets into HTML inputs and preserves existing stored secrets on blank form submission; added regression tests in `plugin/tests/config_test.php`.
- **GLPI 12 Asset Paths (`plugin/setup.php`)**:
  - Fixed `ADD_CSS` and `ADD_JAVASCRIPT` hook registrations to use `public/`-relative paths (`css/hive.css`, `js/hive-copilot.js`) required by GLPI 12.
- Synchronized `plugin/setup.php` (`PLUGIN_HIVE_VERSION`) and `server/Cargo.toml` to `0.3.1`.

## [0.3.0] - 2026-12-04

### Added
- **ACL-Scoped Bounded LRU + TTL Prompt Cache (`server/src/cache.rs`)**:
  - Partitioned strictly by cryptographic `SHA-256(acl_fingerprint || sovereign_only || model || system_prompt_hash || normalized_user_prompt)` where `acl_fingerprint` hashes the caller's normalized GLPI `user_id`, sorted `entity_ids`, sorted `group_ids`, sorted `profile_rights`, `can_see_private`, `is_technician`, and `sovereign_only` flag (zero cross-ACL cache leakage).
  - Supports bounded LRU eviction, deterministic TTL expiration, explicit `bypass_cache`, and runtime hit/miss/eviction/expiration/bypass counters.
- **Hybrid BM25 + Cosine Reciprocal Rank Fusion (RRF) Retriever (`server/src/rag_ranker.rs`)**:
  - Pure-Rust BM25 lexical scorer and cosine vector similarity combiner using Reciprocal Rank Fusion (`1 / (k + rank)`), applied strictly after GLPI ACL pre-filtering (`AccessScope` + optional `required_profile_rights`) so unauthorized documents never leak directly or via IDF statistics.
  - Returns deterministic top-K `RankedCitation` results preserving source metadata (`kb`, `smb`, `sharepoint`).
- **Sovereign-Safe Provider Circuit Breaker (`server/src/circuit_breaker.rs`)**:
  - Tracks consecutive upstream errors per LLM backend (`Closed` -> `Open` -> `HalfOpen`) with configurable failure threshold, cooldown, and bounded probe recovery.
  - Enforces the **Sovereign Lock**: when `sovereign_only = true` and the local Ollama/vLLM circuit is `Open`, fails closed cleanly with `CircuitBreakerError::SovereignFailClosed` instead of failing over to any external cloud LLM; routes to configured cloud fallback only when `sovereign_only = false`.
- **Prometheus `/metrics` Exposition (`server/src/metrics.rs`)**:
  - Exposes `hive_requests_total{provider,status}`, `hive_cache_hits_total`, `hive_cache_misses_total`, `hive_secrets_redacted_total`, `hive_hitl_approvals_total{decision}`, `hive_circuit_breaker_state{provider}`, and `hive_request_duration_seconds` latency histogram buckets (`_bucket`, `_sum`, `_count`) over a lightweight async HTTP `/metrics` (and `/healthz`) server.
- **Rust Integration Tests (`server/tests/v030_integration.rs`)**:
  - End-to-end tests covering cross-ACL cache isolation, hybrid BM25+cosine RRF retrieval across `kb`/`smb`/`sharepoint` after ACL pre-filtering, sovereign-lock fail-closed circuit breaker behavior, and live Prometheus `/metrics` scraping.
- Bumped `server/Cargo.toml` crate version to `0.3.0`.

## [0.2.0] - 2026-12-04

### Added
- **Native GLPI 11/12 Tabler AI Copilot Panel (`plugin/front/copilot.php`, `plugin/src/CopilotPresenter.php`, `plugin/public/js/hive-copilot.js`, `plugin/public/css/hive.css`)**:
  - Embeddable Ticket/Change/Problem Copilot UI styled with native Tabler `--tblr-*` tokens and icons (`ti ti-*`), strictly CSP-compliant (`script-src 'self'`, `style-src 'self'`, zero inline scripts/styles/handlers).
  - Streaming SSE (`EventSource`) client with automatic fallback to JSON polling and clean Abort / Retry controls.
  - Five quick actions: *Summarize Thread*, *Draft Technician Reply*, *Auto-Triage (Category/Urgency/Group)*, *Correlate Dynatrace Problems*, and *Generate KB Draft*.
  - Verifiable ACL-filtered citation badges (KB Article, SMB Doc, SharePoint) with URL validation and confidence indicators.
  - Human-in-the-Loop (HITL) n8n tool-call confirmation card displaying allowlisted tool name, secret-redacted parameters, risk badge, and explicit *Approve & Execute* / *Reject* actions bound to `ApprovalToken` (mutations never auto-execute).
  - Client & server secret-redaction indicator badge powered by `glpi-documentaliste` (fail-open) + built-in fallback redactor.
- **FinOps & AI Governance Dashboard (`plugin/src/FinOpsReporter.php`, upgraded `plugin/front/finops.php`)**:
  - KPI cards for monthly spend vs cap, local (Ollama/vLLM) vs cloud routing %, prompt cache hit rate, deflected self-service tickets, average latency, and draft acceptance rate.
  - Per-entity quota progress bars (`bg-primary` / `bg-warning` at 80% / `bg-danger` at 100%) using CSP-safe width utilities, top model usage breakdown table, and CSV export (`?export=csv`) with OWASP CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Prompt Template & Policy Guard (`plugin/src/PromptCatalog.php`)**:
  - Versioned, SHA-256 auditable EN & FR system prompts for triage, reply drafting, KB generation, storm root-cause summary, self-service deflection, and thread summarization with strict `<ticket_context>...</ticket_context>` prompt-injection boundaries and tag-escape neutralization.
- **PHP Unit Tests**:
  - Added `plugin/tests/copilot_presenter_test.php`, `plugin/tests/finops_reporter_test.php`, and `plugin/tests/prompt_catalog_test.php`.

## [0.1.0] - 2026-12-03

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
