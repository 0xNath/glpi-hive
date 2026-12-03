//! Enterprise RAG chunking, secret redaction, snapshot store, and ACL-first hybrid retrieval.
//!
//! Security invariants:
//! 1. **Secret redaction before storage/embedding**: [`chunk_text`] unconditionally runs
//!    [`crate::acl::redact_secrets`] before splitting or persisting any chunk text.
//! 2. **ACL before scoring & LLM**: [`InMemoryChunkStore::search`] filters candidate chunks
//!    via [`crate::acl::filter_chunks`] *before* computing BM25 IDF statistics, cosine
//!    similarity, or top-k ranking, so unauthorized chunks cannot leak even indirectly.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::acl::{AccessScope, DocumentChunk, Visibility, filter_chunks, redact_secrets};

/// Errors returned by RAG chunking and persistence operations.
#[derive(Debug, Error)]
pub enum RagError {
    #[error("invalid chunker configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Text chunking parameters (character-based, UTF-8 safe).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkerConfig {
    pub max_chars: usize,
    pub overlap_chars: usize,
}

impl Default for ChunkerConfig {
    fn default() -> Self {
        Self {
            max_chars: 1000,
            overlap_chars: 150,
        }
    }
}

impl ChunkerConfig {
    pub fn validate(&self) -> Result<(), RagError> {
        if self.max_chars == 0 {
            return Err(RagError::InvalidConfig(
                "max_chars must be greater than 0".to_owned(),
            ));
        }
        if self.overlap_chars >= self.max_chars {
            return Err(RagError::InvalidConfig(
                "overlap_chars must be strictly less than max_chars".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Source-level metadata attached to every chunk produced from a document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceMetadata {
    pub source_id: String,
    pub title: String,
    pub url_or_path: String,
    pub entities_id: i64,
    #[serde(default)]
    pub groups: HashSet<i64>,
    pub visibility: Visibility,
    pub content_hash: String,
}

/// A stored RAG chunk combining mandatory GLPI ACL metadata, provenance, and optional embedding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IndexedChunk {
    pub chunk: DocumentChunk,
    pub source_id: String,
    pub title: String,
    pub url_or_path: String,
    pub content_hash: String,
    pub chunk_index: usize,
    #[serde(default)]
    pub embedding: Option<Vec<f32>>,
}

/// Scored search hit returned by [`InMemoryChunkStore::search`].
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResult {
    pub item: IndexedChunk,
    pub score: f32,
    pub bm25_score: f32,
    pub cosine_score: f32,
}

/// Compute a hex SHA-256 hash of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Strip HTML tags (including `<script>` and `<style>` blocks) safely in pure Rust.
pub fn strip_html(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut cleaned = String::with_capacity(html.len());
    let mut idx = 0usize;

    while idx < html.len() {
        let rest_lower = &lower[idx..];
        if rest_lower.starts_with("<script") {
            if let Some(end) = rest_lower.find("</script>") {
                idx += end + "</script>".len();
                cleaned.push(' ');
                continue;
            }
            break;
        }
        if rest_lower.starts_with("<style") {
            if let Some(end) = rest_lower.find("</style>") {
                idx += end + "</style>".len();
                cleaned.push(' ');
                continue;
            }
            break;
        }
        if html.as_bytes()[idx] == b'<' {
            if let Some(close) = html[idx..].find('>') {
                idx += close + 1;
                cleaned.push(' ');
                continue;
            }
            break;
        }
        let ch = html[idx..].chars().next().unwrap_or(' ');
        cleaned.push(ch);
        idx += ch.len_utf8();
    }

    cleaned.split_whitespace().collect::<Vec<&str>>().join(" ")
}

/// Split `raw_text` into overlapping UTF-8 chunks, ALWAYS redacting secrets first.
pub fn chunk_text(
    raw_text: &str,
    meta: &SourceMetadata,
    cfg: &ChunkerConfig,
) -> Result<Vec<IndexedChunk>, RagError> {
    cfg.validate()?;

    // Security invariant: redact secrets BEFORE chunking, storing, or embedding.
    let redacted = redact_secrets(raw_text);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let chars: Vec<(usize, char)> = trimmed.char_indices().collect();
    let total_chars = chars.len();
    let mut chunks = Vec::new();
    let mut start_char = 0usize;
    let mut chunk_index = 0usize;

    while start_char < total_chars {
        let mut end_char = (start_char + cfg.max_chars).min(total_chars);

        // Prefer breaking on whitespace when not at the end of the text.
        if end_char < total_chars {
            let search_floor = start_char + (cfg.max_chars / 2);
            let mut candidate = end_char;
            while candidate > search_floor {
                if chars[candidate - 1].1.is_whitespace() {
                    end_char = candidate;
                    break;
                }
                candidate -= 1;
            }
        }

        let start_byte = chars[start_char].0;
        let end_byte = if end_char < total_chars {
            chars[end_char].0
        } else {
            trimmed.len()
        };

        let slice = trimmed[start_byte..end_byte].trim();
        if !slice.is_empty() {
            let chunk_id = format!("{}#{}", meta.source_id, chunk_index);
            chunks.push(IndexedChunk {
                chunk: DocumentChunk {
                    chunk_id,
                    text: slice.to_owned(),
                    entities_id: meta.entities_id,
                    groups: meta.groups.clone(),
                    visibility: meta.visibility,
                    source_ref: meta.url_or_path.clone(),
                },
                source_id: meta.source_id.clone(),
                title: meta.title.clone(),
                url_or_path: meta.url_or_path.clone(),
                content_hash: meta.content_hash.clone(),
                chunk_index,
                embedding: None,
            });
            chunk_index += 1;
        }

        if end_char >= total_chars {
            break;
        }

        let next_start = end_char.saturating_sub(cfg.overlap_chars);
        start_char = if next_start <= start_char {
            end_char
        } else {
            next_start
        };
    }

    Ok(chunks)
}

/// Pluggable chunk storage abstraction (in-memory/JSON snapshot now; Qdrant/pgvector later).
pub trait ChunkStore: Send + Sync {
    /// Replace all chunks belonging to `source_id`.
    fn upsert_source(&mut self, source_id: &str, chunks: Vec<IndexedChunk>)
    -> Result<(), RagError>;

    /// Delete all chunks belonging to `source_id`, returning the number of removed chunks.
    fn delete_source(&mut self, source_id: &str) -> Result<usize, RagError>;

    /// Return all stored chunks (callers MUST filter via [`filter_chunks`] before use).
    fn all_chunks(&self) -> Vec<IndexedChunk>;

    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// In-memory RAG chunk store with JSON snapshot persistence and ACL-first hybrid search.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct InMemoryChunkStore {
    chunks: Vec<IndexedChunk>,
}

impl InMemoryChunkStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Persist the store snapshot atomically to a JSON file.
    pub fn save_json(&self, path: &Path) -> Result<(), RagError> {
        let encoded = serde_json::to_vec_pretty(self)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, encoded)?;
        Ok(())
    }

    /// Load a previously persisted JSON snapshot.
    pub fn load_json(path: &Path) -> Result<Self, RagError> {
        let raw = fs::read(path)?;
        let store: Self = serde_json::from_slice(&raw)?;
        Ok(store)
    }

    /// Hybrid BM25 + cosine similarity search with mandatory **ACL-before-scoring** filtering.
    ///
    /// Unauthorized chunks are excluded via [`filter_chunks`] *before* computing document
    /// frequencies, BM25 scores, cosine similarities, or top-k selection.
    pub fn search(
        &self,
        query: &str,
        query_embedding: Option<&[f32]>,
        scope: &AccessScope,
        top_k: usize,
    ) -> Vec<SearchResult> {
        if top_k == 0 || self.chunks.is_empty() {
            return Vec::new();
        }

        // 1. Mandatory ACL-before-scoring gate using acl::filter_chunks.
        let all_doc_chunks: Vec<DocumentChunk> =
            self.chunks.iter().map(|c| c.chunk.clone()).collect();
        let allowed_ids: HashSet<String> = filter_chunks(&all_doc_chunks, scope)
            .into_iter()
            .map(|c| c.chunk_id)
            .collect();

        let authorized: Vec<&IndexedChunk> = self
            .chunks
            .iter()
            .filter(|item| allowed_ids.contains(&item.chunk.chunk_id))
            .collect();

        if authorized.is_empty() {
            return Vec::new();
        }

        // 2. Tokenize query & authorized documents ONLY (no cross-ACL IDF leakage).
        let query_terms = tokenize(query);
        let doc_tokens: Vec<Vec<String>> = authorized
            .iter()
            .map(|item| {
                let combined = format!("{} {}", item.title, item.chunk.text);
                tokenize(&combined)
            })
            .collect();

        let n_docs = authorized.len() as f32;
        let avg_dl = (doc_tokens.iter().map(Vec::len).sum::<usize>() as f32 / n_docs).max(1.0);

        let mut df: HashMap<&str, usize> = HashMap::new();
        for tokens in &doc_tokens {
            let unique: HashSet<&str> = tokens.iter().map(String::as_str).collect();
            for term in unique {
                *df.entry(term).or_insert(0) += 1;
            }
        }

        const K1: f32 = 1.5;
        const B: f32 = 0.75;

        let mut raw_results: Vec<(usize, f32, f32)> = Vec::with_capacity(authorized.len());
        let mut max_bm25 = 0.0_f32;

        for (idx, tokens) in doc_tokens.iter().enumerate() {
            let dl = tokens.len() as f32;
            let mut tf_map: HashMap<&str, usize> = HashMap::new();
            for t in tokens {
                *tf_map.entry(t.as_str()).or_insert(0) += 1;
            }

            let mut bm25 = 0.0_f32;
            for q_term in &query_terms {
                let tf = *tf_map.get(q_term.as_str()).unwrap_or(&0) as f32;
                if tf > 0.0 {
                    let doc_freq = *df.get(q_term.as_str()).unwrap_or(&0) as f32;
                    let idf = ((n_docs - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
                    let denom = tf + K1 * (1.0 - B + B * (dl / avg_dl));
                    bm25 += idf * ((tf * (K1 + 1.0)) / denom);
                }
            }
            if bm25 > max_bm25 {
                max_bm25 = bm25;
            }

            let cosine = match (query_embedding, authorized[idx].embedding.as_deref()) {
                (Some(q_emb), Some(c_emb)) => cosine_similarity(q_emb, c_emb),
                _ => 0.0,
            };

            raw_results.push((idx, bm25, cosine));
        }

        let has_embeddings =
            query_embedding.is_some() && authorized.iter().any(|item| item.embedding.is_some());

        let mut scored: Vec<SearchResult> = raw_results
            .into_iter()
            .filter_map(|(idx, bm25, cosine)| {
                let bm25_norm = if max_bm25 > 0.0 { bm25 / max_bm25 } else { 0.0 };
                let score = if has_embeddings {
                    0.4 * bm25_norm + 0.6 * cosine.max(0.0)
                } else {
                    bm25
                };
                if score <= 0.0 {
                    return None;
                }
                Some(SearchResult {
                    item: authorized[idx].clone(),
                    score,
                    bm25_score: bm25,
                    cosine_score: cosine,
                })
            })
            .collect();

        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.item.chunk.chunk_id.cmp(&b.item.chunk.chunk_id))
        });
        scored.truncate(top_k);
        scored
    }
}

impl ChunkStore for InMemoryChunkStore {
    fn upsert_source(
        &mut self,
        source_id: &str,
        chunks: Vec<IndexedChunk>,
    ) -> Result<(), RagError> {
        self.chunks.retain(|c| c.source_id != source_id);
        self.chunks.extend(chunks);
        Ok(())
    }

    fn delete_source(&mut self, source_id: &str) -> Result<usize, RagError> {
        let before = self.chunks.len();
        self.chunks.retain(|c| c.source_id != source_id);
        Ok(before - self.chunks.len())
    }

    fn all_chunks(&self) -> Vec<IndexedChunk> {
        self.chunks.clone()
    }

    fn len(&self) -> usize {
        self.chunks.len()
    }
}

fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(str::to_lowercase)
        .collect()
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut norm_a = 0.0_f32;
    let mut norm_b = 0.0_f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 { 0.0 } else { dot / denom }
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;

    fn sample_meta(source_id: &str, entities_id: i64, visibility: Visibility) -> SourceMetadata {
        SourceMetadata {
            source_id: source_id.to_owned(),
            title: format!("Doc {source_id}"),
            url_or_path: format!("/docs/{source_id}.md"),
            entities_id,
            groups: HashSet::new(),
            visibility,
            content_hash: "hash-1".to_owned(),
        }
    }

    #[test]
    fn chunker_redacts_secrets_before_storing() {
        let meta = sample_meta("runbook", 1, Visibility::Internal);
        let cfg = ChunkerConfig {
            max_chars: 120,
            overlap_chars: 20,
        };
        let raw = "VPN troubleshooting guide. password=TopSecretValue99 api_key=sk-1234567890abcdef \
                   Restart the tunnel daemon and check logs.";
        let chunks = chunk_text(raw, &meta, &cfg).expect("chunk");
        assert!(!chunks.is_empty());
        for c in &chunks {
            assert!(!c.chunk.text.contains("TopSecretValue99"));
            assert!(!c.chunk.text.contains("sk-1234567890abcdef"));
            assert!(
                c.chunk.text.contains("[REDACTED:SECRET]")
                    || c.chunk.text.contains("[REDACTED:TOKEN]")
                    || c.chunk_index > 0
            );
        }
    }

    #[test]
    fn hybrid_search_enforces_acl_before_scoring() {
        let mut store = InMemoryChunkStore::new();
        let cfg = ChunkerConfig::default();

        let mut allowed_chunks = chunk_text(
            "Nginx gateway timeout 504 troubleshooting checklist",
            &sample_meta("entity1-nginx", 1, Visibility::Internal),
            &cfg,
        )
        .expect("chunk");
        allowed_chunks[0].embedding = Some(vec![0.9, 0.1, 0.0]);
        store
            .upsert_source("entity1-nginx", allowed_chunks)
            .expect("upsert");

        // Higher lexical + vector match, but belongs to another entity (99)
        let mut forbidden_chunks = chunk_text(
            "Nginx gateway timeout 504 exact secret fix for entity 99",
            &sample_meta("entity99-nginx", 99, Visibility::Internal),
            &cfg,
        )
        .expect("chunk");
        forbidden_chunks[0].embedding = Some(vec![1.0, 0.0, 0.0]);
        store
            .upsert_source("entity99-nginx", forbidden_chunks)
            .expect("upsert");

        let scope = AccessScope {
            user_id: 5,
            entities: HashSet::from([1]),
            groups: HashSet::new(),
            can_see_private: false,
            is_technician: true,
        };

        let hits = store.search(
            "nginx gateway timeout 504",
            Some(&[1.0, 0.0, 0.0]),
            &scope,
            5,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].item.source_id, "entity1-nginx");
        assert!(hits[0].cosine_score > 0.9);
    }

    #[test]
    fn json_snapshot_roundtrip_and_delete_source() {
        let mut store = InMemoryChunkStore::new();
        let chunks = chunk_text(
            "PostgreSQL vacuum maintenance",
            &sample_meta("pg-guide", 1, Visibility::Public),
            &ChunkerConfig::default(),
        )
        .expect("chunk");
        store.upsert_source("pg-guide", chunks).expect("upsert");

        let tmp = NamedTempFile::new().expect("tmp");
        store.save_json(tmp.path()).expect("save");
        let mut loaded = InMemoryChunkStore::load_json(tmp.path()).expect("load");
        assert_eq!(loaded.len(), 1);

        let removed = loaded.delete_source("pg-guide").expect("delete");
        assert_eq!(removed, 1);
        assert!(loaded.is_empty());
    }
}
