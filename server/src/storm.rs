//! Ticket storm / major incident detector with automatic read-only Dynatrace correlation.
//!
//! Uses a rolling time-window keyword/Jaccard clusterer per GLPI entity. When `>= threshold`
//! similar tickets arrive within `window_secs`, the detector optionally queries Dynatrace
//! (read-only `/api/v2/problems`) and emits a structured [`MajorIncidentAlert`] formatted
//! for `ai:alerts` / `glpi-realtime`'s notification bell.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::acl::redact_secrets;
use crate::tools::{ToolRisk, ToolSpec, ToolTransport};
use crate::tools_exec::DynatraceExecutor;

/// Configuration for rolling-window ticket storm detection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StormConfig {
    /// Minimum similar tickets in the rolling window to raise a major-incident alert.
    pub min_cluster_size: usize,
    /// Rolling time window in seconds (default: 15 minutes).
    pub window_secs: u64,
    /// Minimum Jaccard keyword similarity in `[0.0, 1.0]` to join a cluster.
    pub similarity_threshold: f32,
}

impl Default for StormConfig {
    fn default() -> Self {
        Self {
            min_cluster_size: 3,
            window_secs: 900,
            similarity_threshold: 0.35,
        }
    }
}

/// Incoming ticket observation fed into [`StormDetector`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingTicket {
    pub ticket_id: i64,
    pub entities_id: i64,
    pub title: String,
    pub content: String,
    pub timestamp_secs: u64,
}

/// Active Dynatrace problem correlated with a detected ticket storm.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorrelatedProblem {
    pub problem_id: String,
    pub title: String,
}

/// Structured major-incident alert ready for `ai:alerts` and `glpi-realtime` bell fan-out.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MajorIncidentAlert {
    pub channel: String,
    pub entities_id: i64,
    pub ticket_ids: Vec<i64>,
    pub shared_keywords: Vec<String>,
    pub summary: String,
    pub dynatrace_problems: Vec<CorrelatedProblem>,
    pub detected_at_secs: u64,
}

#[derive(Debug, Clone)]
struct StoredTicket {
    ticket_id: i64,
    timestamp_secs: u64,
    keywords: HashSet<String>,
}

/// Rolling-window per-entity ticket storm detector.
#[derive(Debug, Clone)]
pub struct StormDetector {
    config: StormConfig,
    /// Per-entity recent tickets within the rolling window.
    by_entity: HashMap<i64, Vec<StoredTicket>>,
}

impl StormDetector {
    pub fn new(config: StormConfig) -> Self {
        Self {
            config,
            by_entity: HashMap::new(),
        }
    }

    fn extract_keywords(title: &str, content: &str) -> HashSet<String> {
        const STOPWORDS: &[&str] = &[
            "the", "and", "for", "with", "from", "this", "that", "have", "not", "are", "was",
            "les", "des", "une", "pour", "avec", "dans", "sur", "est", "pas", "plus", "nous",
        ];
        let combined = redact_secrets(&format!("{title} {content}"));
        combined
            .split(|c: char| !c.is_alphanumeric())
            .map(str::to_lowercase)
            .filter(|w| w.len() >= 3 && !STOPWORDS.contains(&w.as_str()))
            .collect()
    }

    fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f32 {
        if a.is_empty() || b.is_empty() {
            return 0.0;
        }
        let inter = a.intersection(b).count() as f32;
        let union = a.union(b).count() as f32;
        if union == 0.0 { 0.0 } else { inter / union }
    }

    /// Record an incoming ticket and, if it forms a storm cluster of `>= min_cluster_size`
    /// within `window_secs`, correlate active Dynatrace problems (read-only, fail-open)
    /// and return a [`MajorIncidentAlert`].
    pub async fn ingest(
        &mut self,
        ticket: IncomingTicket,
        dynatrace: Option<&DynatraceExecutor>,
    ) -> Option<MajorIncidentAlert> {
        let keywords = Self::extract_keywords(&ticket.title, &ticket.content);
        let cutoff = ticket
            .timestamp_secs
            .saturating_sub(self.config.window_secs);

        let bucket = self.by_entity.entry(ticket.entities_id).or_default();
        bucket.retain(|t| t.timestamp_secs >= cutoff);
        // Avoid double-counting the same ticket_id.
        bucket.retain(|t| t.ticket_id != ticket.ticket_id);
        bucket.push(StoredTicket {
            ticket_id: ticket.ticket_id,
            timestamp_secs: ticket.timestamp_secs,
            keywords: keywords.clone(),
        });

        let cluster: Vec<&StoredTicket> = bucket
            .iter()
            .filter(|candidate| {
                candidate.ticket_id == ticket.ticket_id
                    || Self::jaccard(&keywords, &candidate.keywords)
                        >= self.config.similarity_threshold
            })
            .collect();

        if cluster.len() < self.config.min_cluster_size {
            return None;
        }

        let mut ticket_ids: Vec<i64> = cluster.iter().map(|t| t.ticket_id).collect();
        ticket_ids.sort_unstable();

        // Find keywords appearing in at least half the clustered tickets.
        let mut kw_counts: HashMap<&str, usize> = HashMap::new();
        for item in &cluster {
            for kw in &item.keywords {
                *kw_counts.entry(kw.as_str()).or_insert(0) += 1;
            }
        }
        let min_freq = (cluster.len() / 2).max(1);
        let mut shared_keywords: Vec<String> = kw_counts
            .into_iter()
            .filter(|(_, count)| *count >= min_freq)
            .map(|(kw, _)| kw.to_owned())
            .collect();
        shared_keywords.sort();
        shared_keywords.truncate(8);

        // Optional read-only Dynatrace correlation (strictly fail-open).
        let dynatrace_problems = if let Some(dt) = dynatrace {
            Self::fetch_dynatrace_problems(dt).await
        } else {
            Vec::new()
        };

        let summary = if dynatrace_problems.is_empty() {
            format!(
                "Potential major incident: {} similar tickets ({}) in entity {} matching [{}]",
                ticket_ids.len(),
                ticket_ids
                    .iter()
                    .map(|id| format!("#{id}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                ticket.entities_id,
                shared_keywords.join(", ")
            )
        } else {
            format!(
                "Major incident detected: {} similar tickets in entity {} correlated with {} active Dynatrace problem(s)",
                ticket_ids.len(),
                ticket.entities_id,
                dynatrace_problems.len()
            )
        };

        Some(MajorIncidentAlert {
            channel: "ai:alerts".to_owned(),
            entities_id: ticket.entities_id,
            ticket_ids,
            shared_keywords,
            summary,
            dynatrace_problems,
            detected_at_secs: ticket.timestamp_secs,
        })
    }

    async fn fetch_dynatrace_problems(dt: &DynatraceExecutor) -> Vec<CorrelatedProblem> {
        let Ok(spec) = ToolSpec::new(
            "dynatrace_storm_problems",
            "Read-only Dynatrace active problems for storm correlation",
            ToolTransport::DynatraceApiV2,
            ToolRisk::ReadOnly,
            "/api/v2/problems",
            json!({"type": "object", "properties": {"from": {"type": "string"}}}),
            HashSet::new(),
            HashSet::new(),
        ) else {
            return Vec::new();
        };

        let Ok(val) = dt.execute_spec(&spec, &json!({"from": "now-30m"})).await else {
            return Vec::new();
        };

        val.get("problems")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| {
                        let problem_id = p.get("problemId").and_then(Value::as_str)?.to_owned();
                        let title = p
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("Active problem")
                            .to_owned();
                        Some(CorrelatedProblem { problem_id, title })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::tools_exec::DEFAULT_MAX_RESPONSE_BYTES;

    #[tokio::test]
    async fn detects_ticket_storm_and_correlates_dynatrace_problems() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"problems":[{"problemId":"P-900","title":"VPN Gateway Down"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let dt = DynatraceExecutor::new(
            format!("http://{addr}"),
            Some("dt-ro-token".to_owned()),
            5,
            DEFAULT_MAX_RESPONSE_BYTES,
        );
        let mut detector = StormDetector::new(StormConfig {
            min_cluster_size: 3,
            window_secs: 600,
            similarity_threshold: 0.3,
        });

        // First two tickets do not trigger storm
        assert!(
            detector
                .ingest(
                    IncomingTicket {
                        ticket_id: 101,
                        entities_id: 1,
                        title: "VPN gateway timeout".to_owned(),
                        content: "Cannot connect to corporate VPN gateway".to_owned(),
                        timestamp_secs: 1000,
                    },
                    Some(&dt),
                )
                .await
                .is_none()
        );

        assert!(
            detector
                .ingest(
                    IncomingTicket {
                        ticket_id: 102,
                        entities_id: 1,
                        title: "Corporate VPN gateway unreachable".to_owned(),
                        content: "VPN timeout error for remote staff".to_owned(),
                        timestamp_secs: 1100,
                    },
                    Some(&dt),
                )
                .await
                .is_none()
        );

        // Unrelated entity 2 ticket must NOT mix with entity 1
        assert!(
            detector
                .ingest(
                    IncomingTicket {
                        ticket_id: 201,
                        entities_id: 2,
                        title: "VPN gateway timeout".to_owned(),
                        content: "VPN timeout".to_owned(),
                        timestamp_secs: 1150,
                    },
                    Some(&dt),
                )
                .await
                .is_none()
        );

        // Third similar ticket in entity 1 within window -> triggers major incident alert!
        let alert = detector
            .ingest(
                IncomingTicket {
                    ticket_id: 103,
                    entities_id: 1,
                    title: "VPN timeout on corporate gateway".to_owned(),
                    content: "Unable to reach VPN gateway since 10:00".to_owned(),
                    timestamp_secs: 1200,
                },
                Some(&dt),
            )
            .await
            .expect("storm alert raised");

        assert_eq!(alert.channel, "ai:alerts");
        assert_eq!(alert.entities_id, 1);
        assert_eq!(alert.ticket_ids, vec![101, 102, 103]);
        assert_eq!(alert.dynatrace_problems.len(), 1);
        assert_eq!(alert.dynatrace_problems[0].problem_id, "P-900");

        server.await.unwrap();
    }
}
