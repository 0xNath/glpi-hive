//! glpi-hive async AI server for GLPI 11 and 12.
//!
//! Security & architectural invariants:
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - GLPI is the sole authority on identity, entities, groups, and ticket rights.
//! - Every RAG chunk is filtered by GLPI ACL metadata (`entities_id`, `groups`, `visibility`)
//!   *before* entering any LLM prompt.
//! - Private/restricted tickets and local-only entities never spill to cloud LLM endpoints.
//! - `glpi-realtime` shared draft streaming uses only the restricted `rt-ai` Valkey ACL keys
//!   (`rt:d:*`, `rt:dl:*`, `rt:dc`) and fails open when disabled or unreachable.
//! - Operational tools (n8n, Dynatrace) enforce strict allowlisting, JSON schema validation,
//!   mandatory `read_only` for Dynatrace, and GLPI Human-in-the-Loop approval tokens for n8n
//!   `action` workflows.

#![forbid(unsafe_code)]

pub mod acl;
pub mod cache;
pub mod circuit_breaker;
pub mod config;
pub mod connectors;
pub mod kb_draft;
pub mod llm;
pub mod metrics;
pub mod pipeline;
pub mod queue;
pub mod quota;
pub mod rag;
pub mod rag_ranker;
pub mod realtime_bridge;
pub mod storm;
pub mod tools;
pub mod tools_exec;
pub mod triage;
