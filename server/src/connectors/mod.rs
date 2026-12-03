//! Enterprise document connectors for `glpi-hive` RAG ingestion.

pub mod fileshare;
pub mod sharepoint;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::rag::RagError;

/// Shared error type for enterprise document connectors.
#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("connector configuration error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upstream API error (HTTP {status}): {body}")]
    Api { status: u16, body: String },
    #[error("RAG store error: {0}")]
    Rag(#[from] RagError),
}

/// Summary counters produced by an incremental connector sync run.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub scanned: usize,
    pub indexed: usize,
    pub skipped_unchanged: usize,
    pub skipped_too_large: usize,
    pub skipped_unsupported: usize,
    pub pruned_deleted: usize,
}
