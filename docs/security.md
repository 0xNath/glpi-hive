# Security & Trust Model

`glpi-hive` handles sensitive IT tickets, internal knowledge bases, and enterprise
documents. Security controls are enforced by architecture rather than prompt instructions.

## 1. Authority & Identity

- **GLPI is the sole authority** on user identity, entity membership, group membership,
  profile rights, and private followup visibility.
- The Rust server **never** accepts raw user-supplied entity or group lists from the
  browser. PHP computes the authenticated user's `AccessScope` inside GLPI
  (`GlpiPlugin\Hive\Access::buildCallerScope()`) and stamps it onto the queued job
  envelope.
- Background jobs (mail digests, `@IA` followups) run under an explicit, least-privilege
  scope computed by GLPI for the target recipient or ticket entity.

## 2. ACL Before LLM (RAG Isolation)

Prompt-based access control ("do not reveal documents from other entities") is insecure
and forbidden. Every indexed document chunk MUST store immutable ACL metadata:

- `entities_id` (int): owning GLPI entity.
- `groups` (set of int): allowed GLPI group IDs (empty means no group restriction beyond
  entity/visibility).
- `visibility` (`public` | `internal` | `private`):
  - `public`: visible to requesters and technicians in the allowed entity.
  - `internal`: visible to technicians/internal users in the allowed entity.
  - `private`: requires explicit `can_see_private` permission and group match (if groups
    are set).

**Enforcement rule**: retrieval MUST filter candidate chunks through `acl::filter_chunks()`
(and push down the same predicates to the vector/search store) **before** any chunk text
is serialized into an LLM prompt.

## 3. Secret Redaction & `glpi-documentaliste`

Tickets and attachments routinely contain passwords, API tokens, private keys, and
personal data.

- Whenever `glpi-documentaliste` is installed, `glpi-hive` reuses its local text
  extraction and OCR and **must** pass all extracted text through
  `SensitiveContentDetector::redact()` before storing chunks in the RAG index or sending
  text to any LLM (local or cloud).
- Both `plugin/src/MentionHook.php` and `server/src/acl.rs` (`redact_secrets`) also apply
  built-in defense-in-depth redaction for PEM private keys, bearer tokens, known API
  token prefixes, and inline credential assignments.

## 4. Hybrid LLM Data Sovereignty

- Administrators configure one or more LLM profiles (on-premise Ollama/vLLM/llama.cpp
  and/or cloud Mistral/Azure OpenAI/OpenAI).
- Routing policy (`server/src/llm.rs` + `acl::must_route_locally`) enforces data
  residency:
  - Embeddings default to an on-premise endpoint so raw document chunks never leave the
    infrastructure during indexing.
  - Entities marked local-only, private tickets, and payloads marked `restricted` are
    routed exclusively to on-premise endpoints. If no local endpoint is configured for a
    restricted payload, the job fails closed (`LlmError::NoLocalProfile`) while GLPI
    itself remains fail-open.

## 5. Valkey Trust Boundary & `glpi-realtime` Isolation

Valkey is a trust boundary. Following `glpi-realtime`'s model:

- The `default` Valkey user is disabled.
- `glpi-hive`'s Rust server authenticates as a dedicated **`rt-ai`** ACL user.
- `rt-ai` is granted access **only** to:
  - `~ai:*` keys and `&ai:*` channels (job queues, server state, copilot streams)
  - `~rt:d:*` and `~rt:dl:*` keys and `&rt:dc` channel (shared draft streaming in
    `glpi-realtime` v2)
- `rt-ai` is **explicitly denied** `rt:s:*` (WebSocket sessions) and `rt:g:*` (per-item
  access grants). Even a compromised AI server cannot forge GLPI sessions or grant
  itself access to arbitrary rooms. `realtime_bridge::validate_rt_ai_key()` enforces
  this boundary in code as defense-in-depth.

See [deploy/examples/valkey-rt-ai.acl](../deploy/examples/valkey-rt-ai.acl).

## 6. Fail-Open Availability

- `plugin/setup.php` wraps runtime initialization in `try { ... } catch (\Throwable)` so
  a configuration error or partial upgrade never causes GLPI to deactivate the plugin or
  break page loads.
- PHP-FPM never performs blocking LLM calls. Queue enqueueing uses short timeouts and
  fails open if Valkey is unreachable.
- `realtime_bridge` fails open when disabled or when Valkey returns an error.
- Intelligent email notifications fall back immediately to standard GLPI emails if the
  server or LLM is slow or down.

## 7. Operational Tool Calling (`n8n` & `Dynatrace`)

LLM tool-calling is restricted by a strict allowlist (`server/src/tools.rs`) enforced in
code — never by prompt instructions:

- **Explicit allowlist**: only administrator-registered tools are exposed to the model
  or callable by the server. Unknown tool names are rejected and audited.
- **GLPI entity & profile scoping**: each tool declares `allowed_entities` and
  `allowed_profiles`. Requesters cannot invoke operational tools; technicians only see
  and execute tools permitted for their GLPI entity and profile.
- **Strict parameter validation**: arguments are validated against the tool's JSON
  Schema (`required`, `additionalProperties: false`, property types) before dispatch.
- **Human-in-the-Loop (HITL) approval for `n8n` `action` workflows**:
  - `read_only` diagnostic workflows may run automatically for authorized technicians.
  - `action` workflows (remediation, restarts, dev/provisioning actions) **always** pause
    with `pending_approval` until a technician explicitly approves the exact
    `(ticket_id, tool_name, sha256(canonical_args))` in GLPI.
  - Every tool invocation (executed, pending approval, or denied) writes an `AuditRecord`
    attached to the ticket.
- **Dynatrace least privilege**: Dynatrace tools are enforced as `read_only` in code
  (both in `Config::validate()` and `ToolSpec::new()`) and must use a scoped read-only
  API token.

## 8. Secrets Handling & Memory Safety

- `server/` enforces `#![forbid(unsafe_code)]` across the entire crate and uses
  `rustls-tls` (pure Rust TLS).
- API keys and Valkey passwords stored in GLPI configuration MUST be registered in
  `Hooks::SECURED_CONFIGS` so GLPI encrypts them with its master key and rotates them on
  `glpi:security:changekey`.
- Server secrets are supplied via environment variables (`GLPI_HIVE_*`) or root-only
  secret files, never committed to git.
