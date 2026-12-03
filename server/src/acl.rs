//! Mandatory ACL-before-LLM filtering, hybrid local-only routing enforcement,
//! and secret redaction for `glpi-hive`.
//!
//! GLPI is the sole authority on identity and rights. Every RAG chunk carries
//! `entities_id`, `groups`, and `visibility` metadata and MUST pass through
//! [`filter_chunks`] before any text enters an LLM prompt.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::config::RoutingPolicy;

/// Visibility level of a RAG document chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Internal,
    Private,
}

/// Data sensitivity classification stamped by GLPI on a job envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Public,
    #[default]
    Internal,
    Restricted,
}

/// GLPI-verified access scope stamped onto a job by the PHP plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessScope {
    pub user_id: i64,
    #[serde(default)]
    pub entities: HashSet<i64>,
    #[serde(default)]
    pub groups: HashSet<i64>,
    #[serde(default)]
    pub can_see_private: bool,
    #[serde(default = "default_is_technician")]
    pub is_technician: bool,
}

fn default_is_technician() -> bool {
    true
}

/// A RAG chunk carrying mandatory GLPI access control metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentChunk {
    pub chunk_id: String,
    pub text: String,
    pub entities_id: i64,
    #[serde(default)]
    pub groups: HashSet<i64>,
    #[serde(default = "default_visibility")]
    pub visibility: Visibility,
    #[serde(default)]
    pub source_ref: String,
}

fn default_visibility() -> Visibility {
    Visibility::Internal
}

/// Return `true` iff `scope` is authorized to view `chunk`.
pub fn is_chunk_allowed(chunk: &DocumentChunk, scope: &AccessScope) -> bool {
    if !scope.entities.contains(&chunk.entities_id) {
        return false;
    }

    match chunk.visibility {
        Visibility::Public => {}
        Visibility::Internal => {
            if !scope.is_technician {
                return false;
            }
        }
        Visibility::Private => {
            if !scope.can_see_private {
                return false;
            }
        }
    }

    // If the chunk is scoped to specific GLPI groups, caller must belong to at least one.
    if !chunk.groups.is_empty() && chunk.groups.is_disjoint(&scope.groups) {
        return false;
    }

    true
}

/// Filter candidate RAG chunks strictly BEFORE passing any text to an LLM.
pub fn filter_chunks(chunks: &[DocumentChunk], scope: &AccessScope) -> Vec<DocumentChunk> {
    chunks
        .iter()
        .filter(|chunk| is_chunk_allowed(chunk, scope))
        .cloned()
        .collect()
}

/// Enforce hybrid local-only routing for restricted payloads, private tickets,
/// and local-only entities.
pub fn must_route_locally(
    entity_id: i64,
    sensitivity: Sensitivity,
    is_private_ticket: bool,
    policy: &RoutingPolicy,
) -> bool {
    if policy.local_only_entities.contains(&entity_id) {
        return true;
    }
    if policy.force_local_for_restricted
        && (sensitivity == Sensitivity::Restricted || is_private_ticket)
    {
        return true;
    }
    false
}

/// Built-in secret redaction helper applied before RAG indexing or LLM submission
/// (defense-in-depth alongside `glpi-documentaliste`'s `SensitiveContentDetector::redact()`).
///
/// Redacts:
/// - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` ... `-----END ... PRIVATE KEY-----`)
/// - Bearer tokens (`Bearer <token>`)
/// - Known token prefixes (`sk-`, `ghp_`, `gho_`, `github_pat_`, `dt0c01.`, `AKIA`, `glpat-`)
/// - Inline credential assignments (`password=`, `passwd=`, `secret=`, `api_key=`, `token=`)
pub fn redact_secrets(input: &str) -> String {
    let without_pem = redact_pem_blocks(input);
    let mut out = String::with_capacity(without_pem.len());

    for (idx, line) in without_pem.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&redact_line(line));
    }
    out
}

fn redact_pem_blocks(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let Some(header_end) = after_begin.find("-----") else {
            break;
        };
        let header_line_end = after_begin[header_end + 5..]
            .find("-----")
            .map(|i| header_end + 5 + i + 5);
        let is_private_key = header_line_end
            .map(|end| after_begin[..end].contains("PRIVATE KEY"))
            .unwrap_or(false);

        if !is_private_key {
            result.push_str(&rest[..start + 11]);
            rest = &rest[start + 11..];
            continue;
        }

        result.push_str(&rest[..start]);
        result.push_str("[REDACTED:PRIVATE_KEY]");

        if let Some(end_marker) = after_begin.find("-----END ") {
            let tail = &after_begin[end_marker + 9..];
            if let Some(close) = tail.find("-----") {
                rest = &tail[close + 5..];
            } else {
                rest = "";
            }
        } else {
            rest = "";
        }
    }

    result.push_str(rest);
    result
}

fn redact_line(line: &str) -> String {
    // Redact `Bearer <token>` case-insensitively while preserving surrounding text.
    let mut tokens: Vec<String> = Vec::new();
    let mut iter = line.split_whitespace().peekable();
    let mut skip_next_as_bearer = false;

    while let Some(word) = iter.next() {
        if skip_next_as_bearer {
            tokens.push("[REDACTED:TOKEN]".to_owned());
            skip_next_as_bearer = false;
            continue;
        }

        if word.eq_ignore_ascii_case("bearer") && iter.peek().is_some() {
            tokens.push(word.to_owned());
            skip_next_as_bearer = true;
            continue;
        }

        tokens.push(redact_word(word));
    }

    if line.is_empty() {
        String::new()
    } else {
        tokens.join(" ")
    }
}

fn redact_word(word: &str) -> String {
    let trimmed = word.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));

    // Known API token prefixes.
    const TOKEN_PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "dt0c01.",
        "AKIA",
        "glpat-",
    ];
    if TOKEN_PREFIXES
        .iter()
        .any(|p| trimmed.starts_with(p) && trimmed.len() >= p.len() + 8)
    {
        return "[REDACTED:TOKEN]".to_owned();
    }

    // Key-value assignments like password=..., api_key:..., secret=...
    for sep in ['=', ':'] {
        if let Some((key, val)) = word.split_once(sep) {
            let key_lower = key
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            let is_sensitive_key = matches!(
                key_lower.as_str(),
                "password"
                    | "passwd"
                    | "pwd"
                    | "secret"
                    | "api_key"
                    | "apikey"
                    | "token"
                    | "access_token"
                    | "private_key"
                    | "client_secret"
            );
            if is_sensitive_key && !val.is_empty() {
                return format!("{key}{sep}[REDACTED:SECRET]");
            }
        }
    }

    word.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tech_scope() -> AccessScope {
        AccessScope {
            user_id: 10,
            entities: HashSet::from([1, 2]),
            groups: HashSet::from([100]),
            can_see_private: false,
            is_technician: true,
        }
    }

    #[test]
    fn filters_cross_entity_cross_group_and_private_chunks() {
        let chunks = vec![
            DocumentChunk {
                chunk_id: "ok-public".to_owned(),
                text: "VPN guide".to_owned(),
                entities_id: 1,
                groups: HashSet::new(),
                visibility: Visibility::Public,
                source_ref: "kb:1".to_owned(),
            },
            DocumentChunk {
                chunk_id: "ok-group".to_owned(),
                text: "Runbook".to_owned(),
                entities_id: 2,
                groups: HashSet::from([100, 200]),
                visibility: Visibility::Internal,
                source_ref: "share:runbook.md".to_owned(),
            },
            DocumentChunk {
                chunk_id: "deny-entity".to_owned(),
                text: "Other entity".to_owned(),
                entities_id: 99,
                groups: HashSet::new(),
                visibility: Visibility::Public,
                source_ref: "kb:99".to_owned(),
            },
            DocumentChunk {
                chunk_id: "deny-group".to_owned(),
                text: "HR only".to_owned(),
                entities_id: 1,
                groups: HashSet::from([999]),
                visibility: Visibility::Internal,
                source_ref: "share:hr.pdf".to_owned(),
            },
            DocumentChunk {
                chunk_id: "deny-private".to_owned(),
                text: "Private incident".to_owned(),
                entities_id: 1,
                groups: HashSet::from([100]),
                visibility: Visibility::Private,
                source_ref: "ticket:42".to_owned(),
            },
        ];

        let allowed = filter_chunks(&chunks, &tech_scope());
        let ids: Vec<&str> = allowed.iter().map(|c| c.chunk_id.as_str()).collect();
        assert_eq!(ids, vec!["ok-public", "ok-group"]);
    }

    #[test]
    fn requester_cannot_see_internal_chunks() {
        let requester = AccessScope {
            user_id: 20,
            entities: HashSet::from([1]),
            groups: HashSet::new(),
            can_see_private: false,
            is_technician: false,
        };
        let internal = DocumentChunk {
            chunk_id: "int-1".to_owned(),
            text: "Tech notes".to_owned(),
            entities_id: 1,
            groups: HashSet::new(),
            visibility: Visibility::Internal,
            source_ref: "kb:2".to_owned(),
        };
        assert!(!is_chunk_allowed(&internal, &requester));
    }

    #[test]
    fn private_ticket_forces_local_routing() {
        let mut policy = RoutingPolicy::default();
        policy.local_only_entities.insert(42);

        assert!(must_route_locally(1, Sensitivity::Internal, true, &policy));
        assert!(must_route_locally(
            1,
            Sensitivity::Restricted,
            false,
            &policy
        ));
        assert!(must_route_locally(42, Sensitivity::Public, false, &policy));
        assert!(!must_route_locally(
            1,
            Sensitivity::Internal,
            false,
            &policy
        ));
    }

    #[test]
    fn redacts_tokens_passwords_and_pem_keys() {
        let text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\n\
                    password=SuperSecret123 api_key=sk-1234567890abcdef\n\
                    dynatrace dt0c01.ABCDEF12.GHIJKLMN\n\
                    -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----";
        let redacted = redact_secrets(text);

        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!redacted.contains("SuperSecret123"));
        assert!(!redacted.contains("sk-1234567890abcdef"));
        assert!(!redacted.contains("dt0c01.ABCDEF12"));
        assert!(!redacted.contains("MIIEowIBAAKCAQEA"));
        assert!(redacted.contains("[REDACTED:TOKEN]"));
        assert!(redacted.contains("[REDACTED:SECRET]"));
        assert!(redacted.contains("[REDACTED:PRIVATE_KEY]"));
    }
}
