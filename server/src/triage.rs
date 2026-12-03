//! Auto-triage suggestion engine combining ticket text + `glpi-documentaliste` OCR
//! descriptions and ACL-filtered RAG retrieval of similar resolved tickets.

use serde::{Deserialize, Serialize};

use crate::acl::{AccessScope, redact_secrets};
use crate::rag::InMemoryChunkStore;

/// Input ticket data for auto-triage (including optional `glpi-documentaliste` OCR text).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageInput {
    pub ticket_id: i64,
    pub entities_id: i64,
    pub title: String,
    pub content: String,
    /// Optional attachment OCR/description produced by `glpi-documentaliste`.
    #[serde(default)]
    pub documentaliste_ocr: Option<String>,
}

/// Similar resolved ticket/document reference surfaced during auto-triage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SimilarTicketRef {
    pub source_id: String,
    pub title: String,
    pub url_or_path: String,
    pub score: f32,
}

/// Structured auto-triage suggestion returned to GLPI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TriageSuggestion {
    pub ticket_id: i64,
    pub suggested_category: String,
    /// GLPI urgency scale: 1 (Very low) .. 5 (Very high).
    pub suggested_urgency: u8,
    pub suggested_group: String,
    pub similar_tickets: Vec<SimilarTicketRef>,
    pub rationale: String,
}

/// Produce a deterministic, redacted auto-triage suggestion combining ticket content,
/// `glpi-documentaliste` OCR text, and ACL-filtered RAG matches.
pub fn suggest_triage(
    input: &TriageInput,
    scope: &AccessScope,
    rag: &InMemoryChunkStore,
) -> TriageSuggestion {
    let mut combined = format!("{} {}", input.title, input.content);
    if let Some(ocr) = input.documentaliste_ocr.as_deref()
        && !ocr.trim().is_empty()
    {
        combined.push(' ');
        combined.push_str(ocr);
    }

    // Defense-in-depth secret redaction before analysis or retrieval.
    let safe_text = redact_secrets(&combined);
    let lower = safe_text.to_ascii_lowercase();
    let words: std::collections::HashSet<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let has_any = |terms: &[&str]| terms.iter().any(|t| words.contains(t));

    let (category, group) = if has_any(&["502", "504", "database", "nginx", "kubernetes", "server"])
    {
        ("Infrastructure & Servers", "SRE / Systems")
    } else if has_any(&["vpn", "dns", "firewall", "network", "wifi"]) {
        ("Network & Connectivity", "Network Ops")
    } else if has_any(&["password", "mfa", "sso", "account", "ldap", "entra"]) {
        ("Identity & Access", "IAM Support")
    } else if has_any(&["printer", "laptop", "monitor", "screen", "keyboard"]) {
        ("Workplace Hardware", "Service Desk")
    } else {
        ("General IT Support", "Service Desk")
    };

    let urgency = if lower.contains("outage")
        || lower.contains("production down")
        || lower.contains("all users")
        || lower.contains("ransomware")
        || lower.contains("critical")
    {
        5
    } else if lower.contains("urgent")
        || lower.contains("502")
        || lower.contains("504")
        || lower.contains("cannot login")
        || lower.contains("blocked")
    {
        4
    } else if lower.contains("slow") || lower.contains("intermittent") || lower.contains("error") {
        3
    } else {
        2
    };

    // ACL-filtered RAG lookup for similar resolved tickets / runbooks.
    let hits = rag.search(&safe_text, None, scope, 3);
    let similar_tickets: Vec<SimilarTicketRef> = hits
        .into_iter()
        .map(|h| SimilarTicketRef {
            source_id: h.item.source_id,
            title: h.item.title,
            url_or_path: h.item.url_or_path,
            score: h.score,
        })
        .collect();

    let ocr_note = if input
        .documentaliste_ocr
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        " (including glpi-documentaliste OCR context)"
    } else {
        ""
    };

    TriageSuggestion {
        ticket_id: input.ticket_id,
        suggested_category: category.to_owned(),
        suggested_urgency: urgency,
        suggested_group: group.to_owned(),
        similar_tickets,
        rationale: format!(
            "Classified as '{category}' (urgency {urgency}/5) -> '{group}'{ocr_note}."
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::acl::Visibility;
    use crate::rag::{ChunkStore, ChunkerConfig, SourceMetadata, chunk_text};

    #[test]
    fn triage_uses_documentaliste_ocr_and_respects_rag_acl() {
        let mut store = InMemoryChunkStore::new();
        let c1 = chunk_text(
            "Resolved ticket: Nginx 502 Bad Gateway fixed by restarting php-fpm",
            &SourceMetadata {
                source_id: "ticket:90".to_owned(),
                title: "Nginx 502 fix".to_owned(),
                url_or_path: "/front/ticket.form.php?id=90".to_owned(),
                entities_id: 1,
                groups: HashSet::new(),
                visibility: Visibility::Internal,
                content_hash: "h1".to_owned(),
            },
            &ChunkerConfig::default(),
        )
        .unwrap();
        store.upsert_source("ticket:90", c1).unwrap();

        let c2 = chunk_text(
            "Nginx 502 secret entity 99 fix",
            &SourceMetadata {
                source_id: "ticket:999".to_owned(),
                title: "Other entity 502".to_owned(),
                url_or_path: "/front/ticket.form.php?id=999".to_owned(),
                entities_id: 99,
                groups: HashSet::new(),
                visibility: Visibility::Internal,
                content_hash: "h2".to_owned(),
            },
            &ChunkerConfig::default(),
        )
        .unwrap();
        store.upsert_source("ticket:999", c2).unwrap();

        let scope = AccessScope {
            user_id: 7,
            entities: HashSet::from([1]),
            groups: HashSet::new(),
            can_see_private: false,
            is_technician: true,
        };

        // Ticket body is vague, but glpi-documentaliste OCR screenshot reveals "Nginx 502 Bad Gateway"
        let suggestion = suggest_triage(
            &TriageInput {
                ticket_id: 500,
                entities_id: 1,
                title: "Intranet broken".to_owned(),
                content: "See attached screenshot".to_owned(),
                documentaliste_ocr: Some("Screenshot OCR: 502 Bad Gateway nginx/1.26".to_owned()),
            },
            &scope,
            &store,
        );

        assert_eq!(suggestion.suggested_category, "Infrastructure & Servers");
        assert_eq!(suggestion.suggested_group, "SRE / Systems");
        assert_eq!(suggestion.suggested_urgency, 4);
        assert_eq!(suggestion.similar_tickets.len(), 1);
        assert_eq!(suggestion.similar_tickets[0].source_id, "ticket:90");
    }
}
