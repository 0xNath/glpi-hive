//! `glpi-realtime` v2 shared draft streaming bridge.
//!
//! Streams AI tokens into `glpi-realtime`'s shared draft keys using ONLY the
//! restricted `rt-ai` Valkey ACL namespace:
//! - Draft key: `rt:d:{room}:followup:ai-{job_id}`
//! - Room draft index key: `rt:dl:{room}`
//! - Change notification channel: `rt:dc`
//!
//! Invariants:
//! - NEVER touches `rt:s:*` (WebSocket sessions) or `rt:g:*` (access grants).
//! - Always **fail-open**: when `realtime.enabled == false` or Valkey returns an error,
//!   draft streaming degrades gracefully without aborting AI job execution.

use std::future::Future;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use fred::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::config::RealtimeConfig;

/// Maximum HTML payload pushed into a `glpi-realtime` shared draft (48 KiB).
pub const MAX_DRAFT_HTML_BYTES: usize = 48 * 1024;

/// Pub/sub channel used by `glpi-realtime` to fan out draft changes.
pub const DRAFT_CHANGE_CHANNEL: &str = "rt:dc";

/// Errors from the underlying Valkey draft store.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("ACL boundary violation: forbidden key or channel '{0}'")]
    AclViolation(String),
    #[error("Valkey draft store error: {0}")]
    Store(String),
}

/// Build the `glpi-realtime` v2 shared draft key: `rt:d:{room}:followup:ai-{job_id}`.
pub fn draft_key(room: &str, job_id: &str) -> String {
    format!("rt:d:{room}:followup:ai-{job_id}")
}

/// Build the `glpi-realtime` v2 room draft list key: `rt:dl:{room}`.
pub fn draft_list_key(room: &str) -> String {
    format!("rt:dl:{room}")
}

/// Verify that a key stays strictly inside the `rt-ai` ACL boundary (`rt:d:*` or `rt:dl:*`).
pub fn validate_rt_ai_key(key: &str) -> Result<(), BridgeError> {
    if key.starts_with("rt:d:") || key.starts_with("rt:dl:") {
        Ok(())
    } else {
        Err(BridgeError::AclViolation(key.to_owned()))
    }
}

/// Writer identity stored inside a `glpi-realtime` draft payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftWriter {
    pub user_id: i64,
    pub name: String,
    pub conn: String,
}

/// Shared draft JSON payload compatible with `glpi-realtime`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDraftPayload {
    pub writer: DraftWriter,
    pub html: String,
    pub private: bool,
    pub updated: u64,
    pub status: String,
}

/// Pub/sub notification published on `rt:dc`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftChangeEvent {
    pub room: String,
    pub kind: String,
    pub draft_id: String,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Storage abstraction for `glpi-realtime` shared drafts (Valkey in production, mock in tests).
pub trait DraftStore: Send + Sync {
    fn set_ex<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(), BridgeError>>;

    fn sadd_ex<'a>(
        &'a self,
        list_key: &'a str,
        member: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(), BridgeError>>;

    fn publish<'a>(
        &'a self,
        channel: &'a str,
        payload: &'a str,
    ) -> BoxFuture<'a, Result<(), BridgeError>>;

    fn del<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BridgeError>>;

    fn srem<'a>(
        &'a self,
        list_key: &'a str,
        member: &'a str,
    ) -> BoxFuture<'a, Result<(), BridgeError>>;
}

/// Production [`DraftStore`] backed by a `fred` Valkey client authenticated as `rt-ai`.
#[derive(Clone)]
pub struct ValkeyDraftStore {
    client: Client,
}

impl ValkeyDraftStore {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl DraftStore for ValkeyDraftStore {
    fn set_ex<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(), BridgeError>> {
        Box::pin(async move {
            validate_rt_ai_key(key)?;
            let exp = Some(Expiration::EX(ttl_secs as i64));
            let _: () = self
                .client
                .set(key, value, exp, None, false)
                .await
                .map_err(|e| BridgeError::Store(e.to_string()))?;
            Ok(())
        })
    }

    fn sadd_ex<'a>(
        &'a self,
        list_key: &'a str,
        member: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(), BridgeError>> {
        Box::pin(async move {
            validate_rt_ai_key(list_key)?;
            let _: i64 = self
                .client
                .sadd(list_key, member)
                .await
                .map_err(|e| BridgeError::Store(e.to_string()))?;
            let _: bool = self
                .client
                .expire(list_key, ttl_secs as i64, None)
                .await
                .map_err(|e| BridgeError::Store(e.to_string()))?;
            Ok(())
        })
    }

    fn publish<'a>(
        &'a self,
        channel: &'a str,
        payload: &'a str,
    ) -> BoxFuture<'a, Result<(), BridgeError>> {
        Box::pin(async move {
            if channel != DRAFT_CHANGE_CHANNEL {
                return Err(BridgeError::AclViolation(channel.to_owned()));
            }
            let _: i64 = self
                .client
                .publish(channel, payload)
                .await
                .map_err(|e| BridgeError::Store(e.to_string()))?;
            Ok(())
        })
    }

    fn del<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BridgeError>> {
        Box::pin(async move {
            validate_rt_ai_key(key)?;
            let _: i64 = self
                .client
                .del(key)
                .await
                .map_err(|e| BridgeError::Store(e.to_string()))?;
            Ok(())
        })
    }

    fn srem<'a>(
        &'a self,
        list_key: &'a str,
        member: &'a str,
    ) -> BoxFuture<'a, Result<(), BridgeError>> {
        Box::pin(async move {
            validate_rt_ai_key(list_key)?;
            let _: i64 = self
                .client
                .srem(list_key, member)
                .await
                .map_err(|e| BridgeError::Store(e.to_string()))?;
            Ok(())
        })
    }
}

/// Fail-open bridge pushing streamed AI draft updates into `glpi-realtime`.
pub struct RealtimeBridge<S: DraftStore> {
    config: RealtimeConfig,
    store: S,
}

impl<S: DraftStore> RealtimeBridge<S> {
    pub fn new(config: RealtimeConfig, store: S) -> Self {
        Self { config, store }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn truncate_html(html: &str) -> String {
        if html.len() <= MAX_DRAFT_HTML_BYTES {
            return html.to_owned();
        }
        let mut end = MAX_DRAFT_HTML_BYTES;
        while end > 0 && !html.is_char_boundary(end) {
            end -= 1;
        }
        html[..end].to_owned()
    }

    /// Publish a streaming draft chunk (`status = "streaming"`). Always fails open.
    pub async fn publish_chunk(
        &self,
        room: &str,
        job_id: &str,
        accumulated_html: &str,
        private: bool,
    ) {
        self.write_draft(room, job_id, accumulated_html, private, "streaming")
            .await;
    }

    /// Publish the final draft state (`status = "ready"`). Always fails open.
    pub async fn finalize_draft(&self, room: &str, job_id: &str, final_html: &str, private: bool) {
        self.write_draft(room, job_id, final_html, private, "ready")
            .await;
    }

    /// Remove a draft (e.g. on cancellation). Always fails open.
    pub async fn clear_draft(&self, room: &str, job_id: &str) {
        if !self.config.enabled {
            return;
        }
        let key = draft_key(room, job_id);
        let list_key = draft_list_key(room);
        let draft_id = format!("ai-{job_id}");

        if let Err(err) = self.store.del(&key).await {
            warn!(error = %err, key = %key, "realtime_bridge clear_draft failed open");
            return;
        }
        if let Err(err) = self.store.srem(&list_key, &draft_id).await {
            warn!(error = %err, list_key = %list_key, "realtime_bridge srem failed open");
        }
        let event = DraftChangeEvent {
            room: room.to_owned(),
            kind: "followup".to_owned(),
            draft_id,
        };
        if let Ok(encoded) = serde_json::to_string(&event)
            && let Err(err) = self.store.publish(DRAFT_CHANGE_CHANNEL, &encoded).await
        {
            warn!(error = %err, "realtime_bridge publish clear failed open");
        }
    }

    async fn write_draft(&self, room: &str, job_id: &str, html: &str, private: bool, status: &str) {
        if !self.config.enabled {
            return;
        }

        let key = draft_key(room, job_id);
        let list_key = draft_list_key(room);
        let draft_id = format!("ai-{job_id}");

        let payload = SharedDraftPayload {
            writer: DraftWriter {
                user_id: self.config.bot_user_id,
                name: self.config.bot_name.clone(),
                conn: format!("ai:{job_id}"),
            },
            html: Self::truncate_html(html),
            private,
            updated: Self::unix_now(),
            status: status.to_owned(),
        };

        let Ok(encoded_draft) = serde_json::to_string(&payload) else {
            return;
        };

        if let Err(err) = self
            .store
            .set_ex(&key, &encoded_draft, self.config.draft_ttl_secs)
            .await
        {
            warn!(error = %err, key = %key, "realtime_bridge set_ex failed open");
            return;
        }

        if let Err(err) = self
            .store
            .sadd_ex(&list_key, &draft_id, self.config.draft_ttl_secs)
            .await
        {
            warn!(error = %err, list_key = %list_key, "realtime_bridge sadd_ex failed open");
            return;
        }

        let event = DraftChangeEvent {
            room: room.to_owned(),
            kind: "followup".to_owned(),
            draft_id,
        };
        if let Ok(encoded_event) = serde_json::to_string(&event)
            && let Err(err) = self
                .store
                .publish(DRAFT_CHANGE_CHANNEL, &encoded_event)
                .await
        {
            warn!(error = %err, "realtime_bridge publish failed open");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Default, Clone)]
    struct MockDraftStore {
        fail_writes: bool,
        writes: Arc<Mutex<Vec<(String, String, u64)>>>,
        list_adds: Arc<Mutex<Vec<(String, String)>>>,
        published: Arc<Mutex<Vec<(String, String)>>>,
        deleted: Arc<Mutex<Vec<String>>>,
    }

    impl DraftStore for MockDraftStore {
        fn set_ex<'a>(
            &'a self,
            key: &'a str,
            value: &'a str,
            ttl_secs: u64,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                validate_rt_ai_key(key)?;
                if self.fail_writes {
                    return Err(BridgeError::Store("valkey down".to_owned()));
                }
                self.writes.lock().expect("lock").push((
                    key.to_owned(),
                    value.to_owned(),
                    ttl_secs,
                ));
                Ok(())
            })
        }

        fn sadd_ex<'a>(
            &'a self,
            list_key: &'a str,
            member: &'a str,
            _ttl_secs: u64,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                validate_rt_ai_key(list_key)?;
                self.list_adds
                    .lock()
                    .expect("lock")
                    .push((list_key.to_owned(), member.to_owned()));
                Ok(())
            })
        }

        fn publish<'a>(
            &'a self,
            channel: &'a str,
            payload: &'a str,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                if channel != DRAFT_CHANGE_CHANNEL {
                    return Err(BridgeError::AclViolation(channel.to_owned()));
                }
                self.published
                    .lock()
                    .expect("lock")
                    .push((channel.to_owned(), payload.to_owned()));
                Ok(())
            })
        }

        fn del<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                validate_rt_ai_key(key)?;
                self.deleted.lock().expect("lock").push(key.to_owned());
                Ok(())
            })
        }

        fn srem<'a>(
            &'a self,
            list_key: &'a str,
            _member: &'a str,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                validate_rt_ai_key(list_key)?;
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn disabled_bridge_is_fail_open_noop() {
        let store = MockDraftStore::default();
        let bridge = RealtimeBridge::new(RealtimeConfig::default(), store.clone());

        bridge
            .publish_chunk("ticket:42", "job-1", "<p>Hi</p>", true)
            .await;

        assert!(store.writes.lock().expect("lock").is_empty());
        assert!(store.published.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn streams_only_to_rt_ai_draft_keys_and_channel() {
        let store = MockDraftStore::default();
        let cfg = RealtimeConfig {
            enabled: true,
            draft_ttl_secs: 600,
            bot_user_id: 9,
            bot_name: "Hive Bot".to_owned(),
        };
        let bridge = RealtimeBridge::new(cfg, store.clone());

        bridge
            .publish_chunk("ticket:42", "job-99", "<p>Draft...</p>", true)
            .await;
        bridge
            .finalize_draft("ticket:42", "job-99", "<p>Draft done.</p>", true)
            .await;

        let writes = store.writes.lock().expect("lock");
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0].0, "rt:d:ticket:42:followup:ai-job-99");
        assert_eq!(writes[0].2, 600);
        let parsed: SharedDraftPayload = serde_json::from_str(&writes[1].1).expect("json");
        assert_eq!(parsed.status, "ready");
        assert_eq!(parsed.html, "<p>Draft done.</p>");
        assert!(parsed.private);

        let lists = store.list_adds.lock().expect("lock");
        assert_eq!(
            lists[0],
            ("rt:dl:ticket:42".to_owned(), "ai-job-99".to_owned())
        );

        let pub_events = store.published.lock().expect("lock");
        assert_eq!(pub_events.len(), 2);
        assert_eq!(pub_events[0].0, "rt:dc");
    }

    #[tokio::test]
    async fn fails_open_when_valkey_errors() {
        let store = MockDraftStore {
            fail_writes: true,
            ..Default::default()
        };
        let cfg = RealtimeConfig {
            enabled: true,
            ..Default::default()
        };
        let bridge = RealtimeBridge::new(cfg, store.clone());

        // Must not panic or propagate error.
        bridge
            .publish_chunk("ticket:42", "job-err", "<p>Draft</p>", true)
            .await;
        assert!(store.published.lock().expect("lock").is_empty());
    }

    #[test]
    fn acl_validator_blocks_session_and_grant_keys() {
        assert!(validate_rt_ai_key("rt:d:ticket:1:followup:ai-1").is_ok());
        assert!(validate_rt_ai_key("rt:dl:ticket:1").is_ok());
        assert!(validate_rt_ai_key("rt:s:session-123").is_err());
        assert!(validate_rt_ai_key("rt:g:ticket:1").is_err());
    }
}
