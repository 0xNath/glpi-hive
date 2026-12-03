# Security & Trust Model

`glpi-hive` handles sensitive IT tickets, internal knowledge bases, and enterprise
documents. Security controls are enforced by architecture rather than prompt instructions.

## 1. Authority & Identity

- **GLPI is the sole authority** on user identity, entity membership, group membership,
  profile rights, and private followup visibility.
- The Python worker **never** accepts raw user-supplied entity or group lists from the
  browser. PHP computes the authenticated user's `AccessScope` inside GLPI and stamps it
  onto the queued job envelope.
- Background jobs (mail digests, `@IA` followups) run under an explicit, least-privilege
  scope computed by GLPI for the target recipient or ticket entity.

## 2. ACL Before LLM (RAG Isolation)

Prompt-based access control ("do not reveal documents from other entities") is insecure
and forbidden. Every indexed document chunk MUST store immutable ACL metadata:

- `entities_id` (int): owning GLPI entity.
- `groups` (list of int): allowed GLPI group IDs (empty means no group restriction beyond
  entity/visibility).
- `visibility` (`public` | `internal` | `private`):
  - `public`: visible to requesters and technicians in the allowed entity.
  - `internal`: visible to technicians/internal users in the allowed entity.
  - `private`: requires explicit `can_see_private` permission and group match (if groups
    are set).

**Enforcement rule**: retrieval MUST filter candidate chunks through `acl.filter_chunks()`
(and push down the same predicates to the vector/search store) **before** any chunk text
is serialized into an LLM prompt.

## 3. Secret Redaction & `glpi-documentaliste`

Tickets and attachments routinely contain passwords, API tokens, private keys, and
personal data.

- Whenever `glpi-documentaliste` is installed, `glpi-hive` reuses its local text
  extraction and OCR and **must** pass all extracted text through
  `SensitiveContentDetector::redact()` before storing chunks in the RAG index or sending
  text to any LLM (local or cloud).
- When `glpi-documentaliste` is not installed, `glpi-hive` applies its own built-in
  redaction pass for common credential patterns before cloud LLM calls.

## 4. Hybrid LLM Data Sovereignty

- Administrators configure one or more LLM profiles (on-premise Ollama/vLLM/llama.cpp
  and/or cloud Mistral/Azure OpenAI/OpenAI).
- Routing policy enforces data residency:
  - Embeddings default to an on-premise endpoint so raw document chunks never leave the
    infrastructure during indexing.
  - Entities marked local-only and payloads marked `restricted` / private are routed
    exclusively to on-premise endpoints. If no local endpoint is configured for a
    restricted payload, the job fails closed (refuses to spill to cloud) while GLPI
    itself remains fail-open.

## 5. Valkey Trust Boundary & `glpi-realtime` Isolation

Valkey is a trust boundary. Following `glpi-realtime`'s model:

- The `default` Valkey user is disabled.
- `glpi-hive`'s worker authenticates as a dedicated **`rt-ai`** ACL user.
- `rt-ai` is granted access **only** to:
  - `~ai:*` keys and `&ai:*` channels (job queues, worker state, copilot streams)
  - `~rt:d:*` keys and `&rt:dc` channel (shared draft streaming in `glpi-realtime`)
- `rt-ai` is **explicitly denied** `rt:s:*` (WebSocket sessions) and `rt:g:*` (per-item
  access grants). Even a compromised AI worker cannot forge GLPI sessions or grant
  itself access to arbitrary rooms.

See [deploy/examples/valkey-rt-ai.acl](../deploy/examples/valkey-rt-ai.acl).

## 6. Fail-Open Availability

- `plugin/setup.php` wraps runtime initialization in `try { ... } catch (\Throwable)` so
  a configuration error or partial upgrade never causes GLPI to deactivate the plugin or
  break page loads.
- PHP-FPM never performs blocking LLM calls. Queue enqueueing uses short timeouts and
  fails open if Valkey is unreachable.
- Intelligent email notifications fall back immediately to standard GLPI emails if the
  worker or LLM is slow or down.

## 7. Secrets Handling

- API keys and Valkey passwords stored in GLPI configuration MUST be registered in
  `Hooks::SECURED_CONFIGS` so GLPI encrypts them with its master key and rotates them on
  `glpi:security:changekey`.
- Worker secrets are supplied via environment variables or root-only secret files, never
  committed to git.
