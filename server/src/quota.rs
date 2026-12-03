//! FinOps daily request/token quota tracker and `(ticket_id, date_mod)` summary cache.
//!
//! Ensures:
//! - Per-entity and per-user daily LLM request & token budgets are enforced before calling LLMs.
//! - Intelligent email notification summaries are cached by `(ticket_id, date_mod, audience)`
//!   so multiple recipients of the same ticket revision reuse one summary without re-calling the LLM.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Quota errors returned when an entity or user exceeds its daily FinOps budget.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuotaError {
    #[error("entity {entity_id} exceeded daily request limit ({limit})")]
    EntityRequestLimit { entity_id: i64, limit: u32 },
    #[error("entity {entity_id} exceeded daily token limit ({limit})")]
    EntityTokenLimit { entity_id: i64, limit: u64 },
    #[error("user {user_id} exceeded daily request limit ({limit})")]
    UserRequestLimit { user_id: i64, limit: u32 },
    #[error("user {user_id} exceeded daily token limit ({limit})")]
    UserTokenLimit { user_id: i64, limit: u64 },
}

/// Daily FinOps quota limits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaPolicy {
    pub max_daily_requests_per_entity: u32,
    pub max_daily_tokens_per_entity: u64,
    pub max_daily_requests_per_user: u32,
    pub max_daily_tokens_per_user: u64,
}

impl Default for QuotaPolicy {
    fn default() -> Self {
        Self {
            max_daily_requests_per_entity: 500,
            max_daily_tokens_per_entity: 2_000_000,
            max_daily_requests_per_user: 100,
            max_daily_tokens_per_user: 400_000,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UsageCounters {
    pub requests: u32,
    pub tokens: u64,
}

/// Per-entity + model FinOps breakdown exported for the GLPI FinOps dashboard (`front/finops.php`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntityModelStat {
    pub entity_id: i64,
    pub model: String,
    pub requests: u32,
    pub tokens: u64,
    pub estimated_cost_usd: f64,
}

/// Aggregated FinOps & Adoption snapshot exported to Valkey (`ai:finops:snapshot`) for GLPI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FinOpsSnapshot {
    pub day: u64,
    pub entity_models: Vec<EntityModelStat>,
    pub drafts_generated: u64,
    pub drafts_accepted: u64,
    pub draft_acceptance_rate: f64,
    pub tool_calls_executed: u64,
    pub tool_calls_pending_approval: u64,
    pub tool_calls_denied: u64,
}

/// Tracks per-entity and per-user daily request and token budgets plus FinOps/adoption metrics.
#[derive(Debug, Clone)]
pub struct QuotaTracker {
    policy: QuotaPolicy,
    entity_usage: HashMap<(u64, i64), UsageCounters>,
    user_usage: HashMap<(u64, i64), UsageCounters>,
    model_usage: HashMap<(u64, i64, String), (u32, u64, f64)>,
    drafts_generated: u64,
    drafts_accepted: u64,
    tool_calls_executed: u64,
    tool_calls_pending_approval: u64,
    tool_calls_denied: u64,
}

impl QuotaTracker {
    pub fn new(policy: QuotaPolicy) -> Self {
        Self {
            policy,
            entity_usage: HashMap::new(),
            user_usage: HashMap::new(),
            model_usage: HashMap::new(),
            drafts_generated: 0,
            drafts_accepted: 0,
            tool_calls_executed: 0,
            tool_calls_pending_approval: 0,
            tool_calls_denied: 0,
        }
    }

    pub fn current_utc_day() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() / 86_400)
            .unwrap_or(0)
    }

    /// Check whether `(entity_id, user_id)` may execute another request on `day`.
    pub fn check_budget(
        &self,
        day: u64,
        entity_id: i64,
        user_id: i64,
        estimated_tokens: u64,
    ) -> Result<(), QuotaError> {
        let e = self
            .entity_usage
            .get(&(day, entity_id))
            .copied()
            .unwrap_or_default();
        if e.requests >= self.policy.max_daily_requests_per_entity {
            return Err(QuotaError::EntityRequestLimit {
                entity_id,
                limit: self.policy.max_daily_requests_per_entity,
            });
        }
        if e.tokens.saturating_add(estimated_tokens) > self.policy.max_daily_tokens_per_entity {
            return Err(QuotaError::EntityTokenLimit {
                entity_id,
                limit: self.policy.max_daily_tokens_per_entity,
            });
        }

        let u = self
            .user_usage
            .get(&(day, user_id))
            .copied()
            .unwrap_or_default();
        if u.requests >= self.policy.max_daily_requests_per_user {
            return Err(QuotaError::UserRequestLimit {
                user_id,
                limit: self.policy.max_daily_requests_per_user,
            });
        }
        if u.tokens.saturating_add(estimated_tokens) > self.policy.max_daily_tokens_per_user {
            return Err(QuotaError::UserTokenLimit {
                user_id,
                limit: self.policy.max_daily_tokens_per_user,
            });
        }

        Ok(())
    }

    /// Record completed request and token usage for `(entity_id, user_id)` on `day`.
    pub fn record_usage(&mut self, day: u64, entity_id: i64, user_id: i64, tokens: u64) {
        let e = self.entity_usage.entry((day, entity_id)).or_default();
        e.requests = e.requests.saturating_add(1);
        e.tokens = e.tokens.saturating_add(tokens);

        let u = self.user_usage.entry((day, user_id)).or_default();
        u.requests = u.requests.saturating_add(1);
        u.tokens = u.tokens.saturating_add(tokens);
    }

    pub fn entity_usage(&self, day: u64, entity_id: i64) -> UsageCounters {
        self.entity_usage
            .get(&(day, entity_id))
            .copied()
            .unwrap_or_default()
    }

    pub fn user_usage(&self, day: u64, user_id: i64) -> UsageCounters {
        self.user_usage
            .get(&(day, user_id))
            .copied()
            .unwrap_or_default()
    }

    /// Record per-entity/model token usage and estimated USD cost (0.0 for local on-prem models).
    pub fn record_model_usage(
        &mut self,
        day: u64,
        entity_id: i64,
        model: &str,
        tokens: u64,
        cost_per_1k_tokens_usd: f64,
    ) {
        let entry = self
            .model_usage
            .entry((day, entity_id, model.to_owned()))
            .or_insert((0, 0, 0.0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(tokens);
        entry.2 += (tokens as f64 / 1000.0) * cost_per_1k_tokens_usd.max(0.0);
    }

    /// Track shared draft generation vs technician acceptance ("Take over").
    pub fn record_draft_outcome(&mut self, accepted: bool) {
        self.drafts_generated = self.drafts_generated.saturating_add(1);
        if accepted {
            self.drafts_accepted = self.drafts_accepted.saturating_add(1);
        }
    }

    /// Track operational tool call outcomes for adoption & security reporting.
    pub fn record_tool_outcome(&mut self, executed: u64, pending_approval: u64, denied: u64) {
        self.tool_calls_executed = self.tool_calls_executed.saturating_add(executed);
        self.tool_calls_pending_approval = self
            .tool_calls_pending_approval
            .saturating_add(pending_approval);
        self.tool_calls_denied = self.tool_calls_denied.saturating_add(denied);
    }

    /// Export a FinOps & Adoption snapshot for `day` (serialized to `ai:finops:snapshot`).
    pub fn export_finops_snapshot(&self, day: u64) -> FinOpsSnapshot {
        let mut entity_models: Vec<EntityModelStat> = self
            .model_usage
            .iter()
            .filter(|((d, _, _), _)| *d == day)
            .map(
                |((_, entity_id, model), (requests, tokens, cost))| EntityModelStat {
                    entity_id: *entity_id,
                    model: model.clone(),
                    requests: *requests,
                    tokens: *tokens,
                    estimated_cost_usd: (*cost * 10_000.0).round() / 10_000.0,
                },
            )
            .collect();
        entity_models.sort_by(|a, b| {
            a.entity_id
                .cmp(&b.entity_id)
                .then_with(|| a.model.cmp(&b.model))
        });

        let rate = if self.drafts_generated == 0 {
            0.0
        } else {
            self.drafts_accepted as f64 / self.drafts_generated as f64
        };

        FinOpsSnapshot {
            day,
            entity_models,
            drafts_generated: self.drafts_generated,
            drafts_accepted: self.drafts_accepted,
            draft_acceptance_rate: (rate * 1000.0).round() / 1000.0,
            tool_calls_executed: self.tool_calls_executed,
            tool_calls_pending_approval: self.tool_calls_pending_approval,
            tool_calls_denied: self.tool_calls_denied,
        }
    }
}

/// Cache key for intelligent email summaries: `(ticket_id, date_mod, audience)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryCacheKey {
    pub ticket_id: i64,
    pub date_mod: String,
    pub audience: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedSummary {
    text: String,
    stored_at_secs: u64,
}

/// In-memory bounded TTL cache for ticket summaries keyed by `(ticket_id, date_mod, audience)`.
#[derive(Debug, Clone)]
pub struct SummaryCache {
    ttl_secs: u64,
    max_entries: usize,
    entries: HashMap<SummaryCacheKey, CachedSummary>,
}

impl SummaryCache {
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            ttl_secs: ttl_secs.max(1),
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn get(&self, key: &SummaryCacheKey) -> Option<&str> {
        let now = Self::now_secs();
        self.entries.get(key).and_then(|entry| {
            if now.saturating_sub(entry.stored_at_secs) <= self.ttl_secs {
                Some(entry.text.as_str())
            } else {
                None
            }
        })
    }

    pub fn put(&mut self, key: SummaryCacheKey, summary: String) {
        if self.entries.len() >= self.max_entries
            && !self.entries.contains_key(&key)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.stored_at_secs)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            key,
            CachedSummary {
                text: summary,
                stored_at_secs: Self::now_secs(),
            },
        );
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_user_and_per_entity_daily_budgets() {
        let mut tracker = QuotaTracker::new(QuotaPolicy {
            max_daily_requests_per_entity: 3,
            max_daily_tokens_per_entity: 1000,
            max_daily_requests_per_user: 2,
            max_daily_tokens_per_user: 600,
        });

        assert!(tracker.check_budget(1, 10, 100, 200).is_ok());
        tracker.record_usage(1, 10, 100, 200);
        assert!(tracker.check_budget(1, 10, 100, 200).is_ok());
        tracker.record_usage(1, 10, 100, 200);

        // User 100 hit 2-request limit
        assert_eq!(
            tracker.check_budget(1, 10, 100, 50),
            Err(QuotaError::UserRequestLimit {
                user_id: 100,
                limit: 2
            })
        );

        // Another user (101) in entity 10 can still run within entity token limit
        assert!(tracker.check_budget(1, 10, 101, 500).is_ok());
        // Exceeding entity token limit (400 + 700 > 1000) is rejected
        assert_eq!(
            tracker.check_budget(1, 10, 101, 700),
            Err(QuotaError::EntityTokenLimit {
                entity_id: 10,
                limit: 1000
            })
        );
    }

    #[test]
    fn summary_cache_hits_on_same_ticket_revision_and_misses_on_new_date_mod() {
        let mut cache = SummaryCache::new(3600, 100);
        let k1 = SummaryCacheKey {
            ticket_id: 42,
            date_mod: "2026-12-03 23:00:00".to_owned(),
            audience: "requester".to_owned(),
        };
        cache.put(k1.clone(), "Ticket is being investigated.".to_owned());
        assert_eq!(cache.get(&k1), Some("Ticket is being investigated."));

        let k2 = SummaryCacheKey {
            ticket_id: 42,
            date_mod: "2026-12-03 23:05:00".to_owned(),
            audience: "requester".to_owned(),
        };
        assert_eq!(cache.get(&k2), None);
    }

    #[test]
    fn exports_finops_snapshot_with_costs_draft_rate_and_tool_stats() {
        let mut tracker = QuotaTracker::new(QuotaPolicy::default());
        tracker.record_model_usage(10, 1, "mistral:7b", 4000, 0.0);
        tracker.record_model_usage(10, 1, "mistral-large-latest", 2000, 0.004);
        tracker.record_draft_outcome(true);
        tracker.record_draft_outcome(true);
        tracker.record_draft_outcome(false);
        tracker.record_tool_outcome(5, 2, 1);

        let snap = tracker.export_finops_snapshot(10);
        assert_eq!(snap.day, 10);
        assert_eq!(snap.entity_models.len(), 2);
        assert_eq!(snap.drafts_generated, 3);
        assert_eq!(snap.drafts_accepted, 2);
        assert!((snap.draft_acceptance_rate - 0.667).abs() < 0.001);
        assert_eq!(snap.tool_calls_executed, 5);
        assert_eq!(snap.tool_calls_pending_approval, 2);
        assert_eq!(snap.tool_calls_denied, 1);
    }
}
