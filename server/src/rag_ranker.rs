//! Hybrid BM25 + Cosine Reciprocal Rank Fusion (RRF) retriever for `glpi-hive`.
//!
//! Security invariant (**ACL-before-scoring & ACL-before-LLM**):
//! Every candidate document is filtered against the caller's GLPI [`AccessScope`]
//! (`user_id`, `entities`, `groups`, `can_see_private`, `is_technician`) and
//! optional `profile_rights` *strictly before* tokenization, IDF statistics,
//! BM25 lexical scoring, cosine similarity, or Reciprocal Rank Fusion.
//! Unauthorized documents can never appear in results or perturb IDF scores.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::acl::{AccessScope, is_chunk_allowed};
use crate::rag::{IndexedChunk, cosine_similarity};

/// Origin connector / knowledge source type for a ranked citation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Kb,
    Smb,
    SharePoint,
}

impl SourceKind {
    /// Canonical lowercase identifier (`"kb"`, `"smb"`, `"sharepoint"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kb => "kb",
            Self::Smb => "smb",
            Self::SharePoint => "sharepoint",
        }
    }

    /// Infer a [`SourceKind`] from a source ID or URL/path when not explicitly tagged.
    pub fn infer(source_id: &str, url_or_path: &str) -> Self {
        let sid = source_id.to_ascii_lowercase();
        let path = url_or_path.to_ascii_lowercase();
        if sid.starts_with("sharepoint")
            || sid.starts_with("sp:")
            || path.contains("sharepoint.com")
        {
            Self::SharePoint
        } else if sid.starts_with("smb")
            || sid.starts_with("share:")
            || sid.starts_with("fs:")
            || path.starts_with("smb://")
            || path.starts_with("\\\\")
        {
            Self::Smb
        } else {
            Self::Kb
        }
    }
}

/// A candidate RAG document carrying mandatory GLPI ACL metadata, optional
/// profile-right restrictions, and connector source kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankableDocument {
    pub item: IndexedChunk,
    pub source_kind: SourceKind,
    /// Optional GLPI profile rights required to view this document (empty = any allowed profile).
    #[serde(default)]
    pub required_profile_rights: HashSet<String>,
}

/// Tuning parameters for BM25 and Reciprocal Rank Fusion (`1 / (k + rank)`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RrfConfig {
    /// RRF smoothing constant `k` (standard default: `60.0`).
    pub rrf_k: f64,
    /// BM25 term-frequency saturation parameter `k1` (standard default: `1.5`).
    pub bm25_k1: f64,
    /// BM25 document-length normalization parameter `b` (standard default: `0.75`).
    pub bm25_b: f64,
    /// Weight applied to the BM25 reciprocal rank term.
    pub bm25_weight: f64,
    /// Weight applied to the cosine similarity reciprocal rank term.
    pub vector_weight: f64,
}

impl Default for RrfConfig {
    fn default() -> Self {
        Self {
            rrf_k: 60.0,
            bm25_k1: 1.5,
            bm25_b: 0.75,
            bm25_weight: 1.0,
            vector_weight: 1.0,
        }
    }
}

/// Deterministic top-K citation returned by [`HybridRrfRetriever::rank`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RankedCitation {
    pub chunk_id: String,
    pub source_id: String,
    pub source_kind: SourceKind,
    pub title: String,
    pub url_or_path: String,
    pub excerpt: String,
    pub rrf_score: f64,
    pub bm25_score: f64,
    pub bm25_rank: Option<usize>,
    pub cosine_score: f64,
    pub cosine_rank: Option<usize>,
}

/// Pure-Rust hybrid BM25 + cosine Reciprocal Rank Fusion retriever with
/// mandatory ACL pre-filtering.
#[derive(Debug, Clone, Copy, Default)]
pub struct HybridRrfRetriever {
    config: RrfConfig,
}

impl HybridRrfRetriever {
    pub fn new(config: RrfConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> RrfConfig {
        self.config
    }

    /// Filter `docs` strictly against `scope` and `caller_profile_rights`, then
    /// rank the authorized subset with BM25 + cosine similarity fused via
    /// Reciprocal Rank Fusion (`1 / (k + rank)`).
    pub fn rank(
        &self,
        docs: &[RankableDocument],
        query: &str,
        query_embedding: Option<&[f32]>,
        scope: &AccessScope,
        caller_profile_rights: &HashSet<String>,
        top_k: usize,
    ) -> Vec<RankedCitation> {
        if top_k == 0 || docs.is_empty() {
            return Vec::new();
        }

        let normalized_caller_rights: HashSet<String> = caller_profile_rights
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect();

        // 1. MANDATORY ACL-BEFORE-SCORING PRE-FILTER.
        // Unauthorized chunks are dropped BEFORE tokenization, IDF, BM25, or vector scoring.
        let authorized: Vec<&RankableDocument> = docs
            .iter()
            .filter(|doc| is_document_allowed(doc, scope, &normalized_caller_rights))
            .collect();

        if authorized.is_empty() {
            return Vec::new();
        }

        // 2. Pure-Rust BM25 lexical scoring over the authorized corpus ONLY.
        let query_terms = tokenize(query);
        let doc_tokens: Vec<Vec<String>> = authorized
            .iter()
            .map(|doc| {
                let combined = format!("{} {}", doc.item.title, doc.item.chunk.text);
                tokenize(&combined)
            })
            .collect();

        let n_docs = authorized.len() as f64;
        let avg_dl = (doc_tokens.iter().map(Vec::len).sum::<usize>() as f64 / n_docs).max(1.0);

        let mut df: HashMap<&str, usize> = HashMap::new();
        for tokens in &doc_tokens {
            let unique: HashSet<&str> = tokens.iter().map(String::as_str).collect();
            for term in unique {
                *df.entry(term).or_insert(0) += 1;
            }
        }

        let mut bm25_scores = vec![0.0_f64; authorized.len()];
        for (idx, tokens) in doc_tokens.iter().enumerate() {
            let dl = tokens.len() as f64;
            let mut tf_map: HashMap<&str, usize> = HashMap::new();
            for term in tokens {
                *tf_map.entry(term.as_str()).or_insert(0) += 1;
            }

            let mut score = 0.0_f64;
            for q_term in &query_terms {
                let tf = *tf_map.get(q_term.as_str()).unwrap_or(&0) as f64;
                if tf > 0.0 {
                    let doc_freq = *df.get(q_term.as_str()).unwrap_or(&0) as f64;
                    let idf = ((n_docs - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
                    let denom = tf
                        + self.config.bm25_k1
                            * (1.0 - self.config.bm25_b + self.config.bm25_b * (dl / avg_dl));
                    score += idf * ((tf * (self.config.bm25_k1 + 1.0)) / denom);
                }
            }
            bm25_scores[idx] = score;
        }

        // 3. Cosine similarity scoring over the authorized corpus ONLY.
        let mut cosine_scores = vec![0.0_f64; authorized.len()];
        if let Some(q_emb) = query_embedding {
            for (idx, doc) in authorized.iter().enumerate() {
                if let Some(c_emb) = doc.item.embedding.as_deref() {
                    cosine_scores[idx] = f64::from(cosine_similarity(q_emb, c_emb));
                }
            }
        }

        // 4. Build deterministic 1-indexed rankings for BM25 and cosine channels.
        let bm25_ranks = compute_ranks(&bm25_scores, &authorized);
        let cosine_ranks = compute_ranks(&cosine_scores, &authorized);

        // 5. Reciprocal Rank Fusion: sum_channel(weight / (k + rank)).
        let k = self.config.rrf_k.max(1.0);
        let mut citations: Vec<RankedCitation> = Vec::with_capacity(authorized.len());

        for (idx, doc) in authorized.iter().enumerate() {
            let b_rank = bm25_ranks[idx];
            let c_rank = cosine_ranks[idx];

            let b_term = b_rank.map_or(0.0, |r| self.config.bm25_weight / (k + r as f64));
            let c_term = c_rank.map_or(0.0, |r| self.config.vector_weight / (k + r as f64));
            let rrf_score = b_term + c_term;

            if rrf_score <= 0.0 {
                continue;
            }

            citations.push(RankedCitation {
                chunk_id: doc.item.chunk.chunk_id.clone(),
                source_id: doc.item.source_id.clone(),
                source_kind: doc.source_kind,
                title: doc.item.title.clone(),
                url_or_path: doc.item.url_or_path.clone(),
                excerpt: doc.item.chunk.text.clone(),
                rrf_score,
                bm25_score: bm25_scores[idx],
                bm25_rank: b_rank,
                cosine_score: cosine_scores[idx],
                cosine_rank: c_rank,
            });
        }

        citations.sort_by(|a, b| {
            b.rrf_score
                .total_cmp(&a.rrf_score)
                .then_with(|| a.chunk_id.cmp(&b.chunk_id))
        });
        citations.truncate(top_k);
        citations
    }
}

fn is_document_allowed(
    doc: &RankableDocument,
    scope: &AccessScope,
    normalized_caller_rights: &HashSet<String>,
) -> bool {
    if !is_chunk_allowed(&doc.item.chunk, scope) {
        return false;
    }
    if doc.required_profile_rights.is_empty() {
        return true;
    }
    doc.required_profile_rights
        .iter()
        .any(|req| normalized_caller_rights.contains(&req.trim().to_ascii_lowercase()))
}

fn compute_ranks(scores: &[f64], authorized: &[&RankableDocument]) -> Vec<Option<usize>> {
    let mut ranked: Vec<usize> = scores
        .iter()
        .enumerate()
        .filter_map(|(idx, &score)| (score > 0.0).then_some(idx))
        .collect();

    ranked.sort_by(|&a, &b| {
        scores[b].total_cmp(&scores[a]).then_with(|| {
            authorized[a]
                .item
                .chunk
                .chunk_id
                .cmp(&authorized[b].item.chunk.chunk_id)
        })
    });

    let mut ranks = vec![None; scores.len()];
    for (pos, idx) in ranked.into_iter().enumerate() {
        ranks[idx] = Some(pos + 1); // 1-indexed rank for RRF: 1 / (k + rank)
    }
    ranks
}

fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(str::to_lowercase)
        .collect()
}

/// Helper to compare floating-point scores deterministically in tests.
#[cfg(test)]
fn approx_eq(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{DocumentChunk, Visibility};

    #[allow(clippy::too_many_arguments)]
    fn make_doc(
        chunk_id: &str,
        source_kind: SourceKind,
        title: &str,
        text: &str,
        entities_id: i64,
        groups: &[i64],
        visibility: Visibility,
        required_rights: &[&str],
        embedding: Option<Vec<f32>>,
    ) -> RankableDocument {
        RankableDocument {
            item: IndexedChunk {
                chunk: DocumentChunk {
                    chunk_id: chunk_id.to_owned(),
                    text: text.to_owned(),
                    entities_id,
                    groups: groups.iter().copied().collect(),
                    visibility,
                    source_ref: format!("{}:/{chunk_id}", source_kind.as_str()),
                },
                source_id: format!("{}-{chunk_id}", source_kind.as_str()),
                title: title.to_owned(),
                url_or_path: format!("{}:/{chunk_id}", source_kind.as_str()),
                content_hash: "h".to_owned(),
                chunk_index: 0,
                embedding,
            },
            source_kind,
            required_profile_rights: required_rights.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn tech_scope(entities: &[i64], groups: &[i64]) -> AccessScope {
        AccessScope {
            user_id: 42,
            entities: entities.iter().copied().collect(),
            groups: groups.iter().copied().collect(),
            can_see_private: false,
            is_technician: true,
        }
    }

    #[test]
    fn rrf_fuses_bm25_and_cosine_deterministically_with_source_metadata() {
        let retriever = HybridRrfRetriever::new(RrfConfig::default());
        let docs = vec![
            // Strong in BOTH BM25 and cosine -> should win RRF!
            make_doc(
                "kb-1",
                SourceKind::Kb,
                "VPN Tunnel Timeout 504",
                "VPN tunnel gateway timeout 504 reset IPsec daemon",
                1,
                &[],
                Visibility::Internal,
                &[],
                Some(vec![0.95, 0.05, 0.0]),
            ),
            // Strongest lexical match only, orthogonal vector
            make_doc(
                "smb-1",
                SourceKind::Smb,
                "VPN Tunnel Timeout 504 Runbook",
                "VPN tunnel timeout 504 timeout 504 timeout 504 checklist",
                1,
                &[10],
                Visibility::Internal,
                &[],
                Some(vec![0.0, 1.0, 0.0]),
            ),
            // Strongest vector match only, weak lexical overlap
            make_doc(
                "sp-1",
                SourceKind::SharePoint,
                "Remote Access Architecture",
                "Corporate remote gateway connectivity troubleshooting",
                1,
                &[],
                Visibility::Public,
                &[],
                Some(vec![1.0, 0.0, 0.0]),
            ),
        ];

        let hits = retriever.rank(
            &docs,
            "vpn tunnel timeout 504",
            Some(&[1.0, 0.0, 0.0]),
            &tech_scope(&[1], &[10]),
            &HashSet::new(),
            3,
        );

        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].chunk_id, "kb-1");
        assert_eq!(hits[0].source_kind, SourceKind::Kb);
        assert_eq!(hits[0].source_kind.as_str(), "kb");
        assert_eq!(hits[0].bm25_rank, Some(2));
        assert_eq!(hits[0].cosine_rank, Some(2));
        let expected_rrf = 1.0 / 62.0 + 1.0 / 62.0;
        assert!(approx_eq(hits[0].rrf_score, expected_rrf));

        // Verify smb & sharepoint metadata preserved
        let kinds: HashSet<SourceKind> = hits.iter().map(|h| h.source_kind).collect();
        assert!(kinds.contains(&SourceKind::Kb));
        assert!(kinds.contains(&SourceKind::Smb));
        assert!(kinds.contains(&SourceKind::SharePoint));
    }

    #[test]
    fn acl_prefilter_blocks_unauthorized_docs_before_idf_and_scoring() {
        let retriever = HybridRrfRetriever::default();
        let allowed_doc = make_doc(
            "ok-kb",
            SourceKind::Kb,
            "Postgres Vacuum",
            "PostgreSQL vacuum freeze maintenance runbook",
            1,
            &[10],
            Visibility::Internal,
            &["hive:read"],
            Some(vec![0.8, 0.2]),
        );

        let scope = tech_scope(&[1], &[10]);
        let rights = HashSet::from(["hive:read".to_owned()]);

        // Baseline score with ONLY authorized document
        let baseline = retriever.rank(
            std::slice::from_ref(&allowed_doc),
            "postgresql vacuum",
            Some(&[1.0, 0.0]),
            &scope,
            &rights,
            5,
        );
        assert_eq!(baseline.len(), 1);

        // Now add unauthorized docs (wrong entity, wrong group, private visibility, missing profile right)
        let mixed = vec![
            allowed_doc,
            make_doc(
                "deny-entity",
                SourceKind::SharePoint,
                "Postgres Vacuum Secret",
                "PostgreSQL vacuum secret entity 99",
                99,
                &[10],
                Visibility::Public,
                &[],
                Some(vec![1.0, 0.0]),
            ),
            make_doc(
                "deny-group",
                SourceKind::Smb,
                "Postgres Vacuum HR",
                "PostgreSQL vacuum HR only",
                1,
                &[999],
                Visibility::Internal,
                &[],
                Some(vec![1.0, 0.0]),
            ),
            make_doc(
                "deny-private",
                SourceKind::Kb,
                "Postgres Vacuum Private",
                "PostgreSQL vacuum private ticket",
                1,
                &[10],
                Visibility::Private,
                &[],
                Some(vec![1.0, 0.0]),
            ),
            make_doc(
                "deny-right",
                SourceKind::SharePoint,
                "Postgres Vacuum Admin",
                "PostgreSQL vacuum super-admin only",
                1,
                &[10],
                Visibility::Internal,
                &["hive:admin"],
                Some(vec![1.0, 0.0]),
            ),
        ];

        let filtered = retriever.rank(
            &mixed,
            "postgresql vacuum",
            Some(&[1.0, 0.0]),
            &scope,
            &rights,
            5,
        );

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].chunk_id, "ok-kb");
        // Crucially, BM25 IDF and RRF scores are IDENTICAL to baseline: zero cross-ACL IDF leakage!
        assert!(approx_eq(filtered[0].bm25_score, baseline[0].bm25_score));
        assert!(approx_eq(filtered[0].rrf_score, baseline[0].rrf_score));
    }
}
