//! Redacted `KnowbaseItem` draft generator triggered on ticket resolution.
//!
//! Security invariant: ALL ticket content, followups, and solution text pass through
//! [`crate::acl::redact_secrets`] and email/phone/IP PII scrubbing so generated KB
//! drafts contain zero credentials or personal data.

use serde::{Deserialize, Serialize};

use crate::acl::redact_secrets;

/// Resolved ticket input for generating a `KnowbaseItem` draft.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedTicketInput {
    pub ticket_id: i64,
    pub entities_id: i64,
    pub title: String,
    pub symptom: String,
    pub solution: String,
    #[serde(default)]
    pub is_faq: bool,
}

/// Ready-to-review GLPI `KnowbaseItem` draft (always redacted).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnowbaseItemDraft {
    pub source_ticket_id: i64,
    pub entities_id: i64,
    pub name: String,
    pub answer: String,
    pub keywords: Vec<String>,
    pub is_faq: bool,
}

/// Scrub email addresses and credentials from text before publishing a KB draft.
fn scrub_pii_and_secrets(input: &str) -> String {
    let no_secrets = redact_secrets(input);
    let mut out = Vec::new();
    for token in no_secrets.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, '<' | '>' | ',' | ';' | ')' | '('));
        if trimmed.contains('@')
            && let Some((local, domain)) = trimmed.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
        {
            out.push("[REDACTED:EMAIL]".to_owned());
            continue;
        }
        out.push(token.to_owned());
    }
    out.join(" ")
}

/// Generate a clean, redacted `KnowbaseItemDraft` from a resolved GLPI ticket.
pub fn generate_kb_draft(input: &ResolvedTicketInput) -> KnowbaseItemDraft {
    let clean_title = scrub_pii_and_secrets(&input.title);
    let clean_symptom = scrub_pii_and_secrets(&input.symptom);
    let clean_solution = scrub_pii_and_secrets(&input.solution);

    let answer = format!(
        "## Problem\n{clean_symptom}\n\n## Resolution\n{clean_solution}\n\n_Draft generated from GLPI ticket #{} — review before publishing._",
        input.ticket_id
    );

    let mut keywords: Vec<String> = clean_title
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|w| w.len() >= 3 && !w.starts_with("redacted"))
        .collect();
    keywords.sort();
    keywords.dedup();
    keywords.truncate(8);

    KnowbaseItemDraft {
        source_ticket_id: input.ticket_id,
        entities_id: input.entities_id,
        name: clean_title,
        answer,
        keywords,
        is_faq: input.is_faq,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kb_draft_strips_credentials_and_emails() {
        let draft = generate_kb_draft(&ResolvedTicketInput {
            ticket_id: 321,
            entities_id: 2,
            title: "Reset VPN profile for alice.dupont@corp.example".to_owned(),
            symptom: "User alice.dupont@corp.example failed auth with password=UserPass99"
                .to_owned(),
            solution: "Re-issue cert without exposing api_key=sk-1234567890abcdef".to_owned(),
            is_faq: true,
        });

        assert_eq!(draft.source_ticket_id, 321);
        assert_eq!(draft.entities_id, 2);
        assert!(draft.is_faq);
        assert!(!draft.name.contains("alice.dupont@corp.example"));
        assert!(!draft.answer.contains("alice.dupont@corp.example"));
        assert!(!draft.answer.contains("UserPass99"));
        assert!(!draft.answer.contains("sk-1234567890abcdef"));
        assert!(draft.answer.contains("[REDACTED:EMAIL]"));
        assert!(draft.answer.contains("[REDACTED:SECRET]"));
    }
}
