# glpi-hive

[![CI](https://github.com/0xNath/glpi-hive/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-hive/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-2f6feb)](plugin/setup.php)
[![Rust server](https://img.shields.io/badge/Rust-server-dea584)](server/)
[![PHP >= 8.2](https://img.shields.io/badge/PHP-%E2%89%A58.2-777bb4)](plugin/)
[![License: GPL-3.0-or-later](https://img.shields.io/github/license/0xNath/glpi-hive)](LICENSE)

AI assistant, enterprise document RAG, and intelligent mail notifications for **GLPI 11 and 12**.

- **GLPI plugin** (`plugin/`, key `hive`, namespace `GlpiPlugin\Hive`, PHP 8.2+): hooks,
  configuration (`Hooks::CONFIG_PAGE`, `Hooks::SECURED_CONFIGS`), profile access control,
  `@IA` mention detection with secret redaction, and non-blocking job enqueueing.
- **Async AI server** (`server/`, Rust edition 2024, `#![forbid(unsafe_code)]`, static
  binary): hybrid OpenAI-compatible HTTP/SSE client (on-premise + cloud), ACL-filtered
  RAG retrieval, allowlisted & HITL-gated operational tools (`n8n` + read-only
  `Dynatrace`), and optional streaming into `glpi-realtime`.

## Screenshots (GLPI 12)

| Native Tabler AI Copilot (`front/copilot.php`) | FinOps & AI Governance (`front/finops.php`) |
|---|---|
| ![GLPI 12 Hive AI Copilot panel with quick actions and local LLM routing](docs/img/copilot.png) | ![GLPI 12 Hive FinOps and AI Governance dashboard](docs/img/finops.png) |

![GLPI 12 Hive plugin configuration](docs/img/config.png)

## Key Features

### 1. Three Ticket Timeline Modes & Native Tabler Copilot (`v0.2.0`)
1. **Shared draft mode** — streams tokens live into a shared draft via `glpi-realtime`
   (when installed); technicians review, edit, and click **Take over** before sending.
2. **`@IA` private followup mode** — mentioning `@IA` in a ticket triggers an automatic
   private followup with root-cause analysis, summary, or troubleshooting checklist.
3. **Native Tabler Copilot panel (`front/copilot.php`)** — embeddable Ticket / Change /
   Problem Q&A panel with SSE streaming + JSON polling fallback, Abort/Retry controls,
   five quick actions (*Summarize Thread*, *Draft Technician Reply*, *Auto-Triage*,
   *Correlate Dynatrace Problems*, *Generate KB Draft*), ACL-verified citation badges,
   secret-redaction indicators, and explicit HITL `ApprovalToken` confirmation cards
   (strict CSP: zero inline scripts, styles, or event handlers).

### 1b. FinOps & AI Governance Dashboard (`front/finops.php`)
- Native GLPI Tabler dashboard tracking monthly spend vs cap, local (Ollama/vLLM) vs
  cloud routing %, prompt cache hit rate, deflected self-service tickets, average
  latency, per-entity quota progress bars (80% warning / 100% danger thresholds), top
  model usage breakdown, and CSV export (`?export=csv`) with formula-injection
  neutralization.

### 1c. Versioned Prompt Catalog & Policy Guard (`src/PromptCatalog.php`)
- Auditable EN/FR system prompt templates with strict `<ticket_context>...</ticket_context>`
  prompt-injection boundaries, tag-escape neutralization, and mandatory secret redaction.

### 2. Intelligent Email Notifications (Fail-Open)
- **Recipient-aware summaries**: clear, non-jargon status updates for requesters;
  technical context and similar resolved tickets for technicians.
- **Periodic digests**: SLA risk alerts, pending approvals, and recurring incident
  detection.
- **Always fail-open**: if the server or LLM is slow or unavailable, GLPI sends its
  standard notification without delay.

### 3. Hybrid LLM Support, Sovereign-Safe Circuit Breaker & ACL Prompt Cache (`v0.3.0`)
- Single OpenAI-compatible HTTP/SSE interface (`/v1/chat/completions`, `/v1/embeddings`).
- Run **on-premise models** (Ollama, vLLM, llama.cpp) and **cloud APIs** (Mistral,
  Azure OpenAI, OpenAI) simultaneously.
- Route requests by **entity** and **sensitivity** (e.g., force embeddings and private
  or sensitive tickets to local models).
- **Sovereign-safe provider circuit breaker (`server/src/circuit_breaker.rs`)**: tracks
  consecutive upstream failures (`Closed` -> `Open` -> `HalfOpen`) with configurable
  cooldown. On an `Open` local circuit, routes to a configured cloud fallback *only* when
  `sovereign_only = false`; when `sovereign_only = true`, fails closed cleanly instead of
  leaking data to cloud providers.
- **ACL-scoped bounded LRU + TTL prompt cache (`server/src/cache.rs`)**: keyed strictly
  by `SHA-256(acl_fingerprint || sovereign_only || model || system_prompt_hash || normalized_user_prompt)`
  with explicit `bypass_cache` support so callers with different GLPI entities, groups, or
  profile rights never share cached responses.
- **Hybrid BM25 + cosine Reciprocal Rank Fusion retriever (`server/src/rag_ranker.rs`)**:
  pure-Rust BM25 + cosine RRF (`1 / (k + rank)`) applied strictly after ACL pre-filtering,
  returning deterministic top-K citations tagged by source (`kb`, `smb`, `sharepoint`).
- **Prometheus `/metrics` exposition (`server/src/metrics.rs`)**: exposes
  `hive_requests_total{provider,status}`, `hive_cache_hits_total`,
  `hive_cache_misses_total`, `hive_secrets_redacted_total`,
  `hive_hitl_approvals_total{decision}`, `hive_circuit_breaker_state{provider}`, and
  `hive_request_duration_seconds` latency histogram buckets.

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
- **`glpi-realtime`**: dedicated restricted Valkey ACL user `rt-ai` (`rt:d:*`, `rt:dl:*`,
  `rt:dc`, `ai:*` only — never `rt:s:*` or `rt:g:*`) streams tokens through
  `glpi-realtime`'s Rust WebSocket server to authorized room subscribers.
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
- [Production Deployment Guide](docs/deployment.md)
- [Security & Trust Model](docs/security.md)
- [Integrations & Credentials Guide](docs/integrations.md)
- [Roadmap](docs/roadmap.md)

## Development Quickstart

```bash
# Rust server formatting, lints, and tests
cargo fmt --manifest-path server/Cargo.toml -- --check
cargo clippy --manifest-path server/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path server/Cargo.toml

# PHP syntax check and unit tests
for f in plugin/setup.php plugin/hook.php plugin/front/*.php plugin/ajax/*.php plugin/src/*.php plugin/tests/*.php; do
  php -l "$f"
done
for t in plugin/tests/*_test.php; do
  php "$t"
done
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).
