# glpi-hive: notes for coding agents

AI assistant, enterprise document RAG, and intelligent mail notifications for GLPI 11 and 12:
GLPI plugin (`plugin/`, PHP 8.2+, key `hive`, namespace `GlpiPlugin\Hive`) and async AI
server (`server/`, Rust edition 2024, `#![forbid(unsafe_code)]`).

**`CLAUDE.md` is the project's rulebook.** Every rule in it applies to any coding agent
working here (where it says "Claude", read "the agent"). Read it in full before changing
anything. If `HANDOVER.md` exists, read it next.

## The essentials (details in CLAUDE.md)

- Answer the maintainer in **French**; code, comments, docs, and commit messages in
  **English**.
- Never push directly to `master`: work on a branch, open a pull request, and enable
  auto-merge (`gh pr merge --auto --squash`) once CI is configured.
  Push with `git -c credential.helper= -c credential.helper='!gh auth git-credential' push -u origin <branch>`
  (do not modify git's configuration).
- Never without the maintainer: tags and releases, secrets, repository settings, deleting
  unmerged branches, rewriting published history, force pushes, deploying with `sudo`,
  spending money, or speaking publicly for the project.
- **Security invariants (non-negotiable)**:
  - `#![forbid(unsafe_code)]` across `server/`.
  - GLPI is the sole authority on identity and access rights.
  - **ACL before LLM**: every RAG chunk carries `entities_id`, `groups`, and `visibility`
    metadata and is filtered *before* entering any LLM prompt.
  - **Secret redaction**: when `glpi-documentaliste` is installed, always redact secrets
    via `SensitiveContentDetector::redact()` before indexing or sending text to any LLM.
  - **Fail-open everywhere**: GLPI must never block or break if Valkey, the Rust server,
    or an LLM endpoint is slow or unreachable. Zero blocking LLM calls in PHP-FPM.
  - **Least-privilege Valkey ACL**: when integrating with `glpi-realtime`, the AI server
    uses a dedicated `rt-ai` user limited to `rt:d:*`, `rt:dl:*`, `rt:dc`, and `ai:*` —
    never `rt:s:*` (sessions) or `rt:g:*` (grants).
- A bug fix comes with a test that fails without it: show it failing on the old code.
- Verify by running commands and report the actual output.
- Dependencies and CI actions: exact versions at least two weeks old; pin GitHub Actions
  to full commit SHAs with the version in a comment.
- Never write system configuration (vhosts, systemd units, `/etc`): ship examples in
  `deploy/examples/`. No `sudo` on this machine.

## This machine

- Shared maintainer desktop (31 GiB RAM): **one heavy job at a time** (never run two
  heavy jobs together: container builds, cargo build/test, e2e environments, local LLM
  inference, large test suites). Tear down disposable environments when finished.
- `composer` is not installed locally; PHPStan runs in CI. Do not download unpinned tool
  binaries locally.
- Podman, not Docker; rootless: no port below 1024, unix socket paths under 108 bytes.
