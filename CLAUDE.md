# glpi-hive: notes for Claude Code

AI assistant, enterprise document RAG, and intelligent mail notifications for GLPI 11 and 12:
- GLPI plugin (`plugin/`, PHP 8.2+, plugin key `hive`, namespace `GlpiPlugin\Hive`)
- Async AI server (`server/`, Rust edition 2024, `#![forbid(unsafe_code)]`, OpenAI-compatible
  HTTP/SSE client for on-premise and cloud LLMs, ACL-filtered RAG, allowlisted tools, Valkey
  job queue)
- Deployment examples (`deploy/examples/`)

See [README.md](README.md) for the product overview, [docs/architecture.md](docs/architecture.md)
for system design, [docs/security.md](docs/security.md) for the trust model, and
[docs/roadmap.md](docs/roadmap.md) for milestones and agent-sized tasks.

## Working rules (the maintainer's)

- Answer the maintainer in **French**; code, comments, docs, and commit messages in
  **English**.
- Never write system configuration (vhosts, units, `/etc`); ship examples in
  `deploy/examples/`. No `sudo` on this machine.
- Do not commit the project to anything on the maintainer's behalf (response times,
  support, guarantees) in docs or policies.
- Dependencies and CI actions: exact versions at least two weeks old; GitHub Actions
  pinned to a commit SHA with the version in a comment.

## Autonomy

**On its own**
- Work on a branch (`claude/<topic>` or `<agent>/<topic>`), commit, push, open a pull
  request, and enable auto-merge (`gh pr merge --auto --squash`) when branch protection
  and CI are active. Never push directly to `master`.
- Push through `gh` without touching git's configuration:
  `git -c credential.helper= -c credential.helper='!gh auth git-credential' push -u origin <branch>`.
- Reproduce bugs, add a test that fails without the fix, verify the fix, open a PR.

**On its own, but say so in the pull request and CHANGELOG**
- Changes of defaults, configuration users must edit, upgrade behaviour, or the job/queue
  protocol: state the decision and alternatives in the PR description.

**Never without the maintainer**
- Tags and releases, secrets, repository settings and branch protection, deleting
  unmerged branches, rewriting published history, force pushes.
- Anything said publicly in the project's name beyond issue and PR comments.
- Deploying to the maintainer's server (`sudo`).
- Spending money (paid cloud LLM API calls in CI, paid services).

## Architectural & security invariants

1. **`#![forbid(unsafe_code)]` across `server/`.** Static Rust binary following the same
   stack and discipline as `glpi-realtime` (`tokio`, `serde`, `tracing`, `clap`, `figment`,
   `fred`, `reqwest` with `rustls-tls`).
2. **GLPI is the sole authority on identity and rights.** The server never trusts
   client-supplied entity/group claims; GLPI stamps the caller's authorized scope onto
   each enqueued job.
3. **ACL before LLM.** Every RAG chunk carries `entities_id`, `groups`, and `visibility`
   metadata. Retrieval MUST filter by the caller's GLPI scope *before* passing chunks to
   the LLM prompt.
4. **Secret redaction before indexing or LLM calls.** When `glpi-documentaliste` is
   installed, reuse its local text extraction / OCR and ALWAYS pass extracted text
   through `SensitiveContentDetector::redact()` before RAG indexing or LLM submission.
5. **Fail-open everywhere.** Nothing in `plugin/setup.php` may throw before its `try`
   wrapper (GLPI deactivates a plugin whose `plugin_init` throws). If Valkey, the Rust
   server, or any LLM is slow or down, GLPI and standard email notifications continue
   normally. Never make blocking LLM HTTP calls from PHP-FPM.
6. **Hybrid LLM routing.** Support on-premise (Ollama, vLLM, llama.cpp) and cloud
   (Mistral, Azure OpenAI, OpenAI) OpenAI-compatible endpoints simultaneously, with
   routing rules by entity and sensitivity (e.g., embeddings and private/sensitive tickets
   forced to local models).
7. **Optional ecosystem integrations (fail-open).**
   - `glpi-realtime`: stream tokens into shared drafts via Valkey using the restricted
     `rt-ai` ACL user (`rt:d:*`, `rt:dl:*`, `rt:dc`, `ai:*` only — NEVER `rt:s:*` or
     `rt:g:*`).
   - `glpi-documentaliste`: optional reuse of text extraction, OCR, and mandatory secret
     redaction.

## Verify, do not assume

Run and report actual output before finishing any change:

```bash
cargo fmt --manifest-path server/Cargo.toml -- --check
cargo clippy --manifest-path server/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path server/Cargo.toml
for f in plugin/setup.php plugin/hook.php plugin/front/*.php plugin/ajax/*.php plugin/src/*.php plugin/tests/*.php; do php -l "$f"; done
for t in plugin/tests/*_test.php; do php "$t"; done
```

A bug fix always includes a test that fails on the old code.

## This machine

- Shared desktop (31 GiB RAM): **one heavy job at a time** (container builds, cargo
  build/test, e2e environments, local Ollama/vLLM inference, large test runs).
- Podman rootless: no port below 1024; unix socket paths under 108 bytes.
- `composer` is not installed locally; PHPStan runs in CI.
