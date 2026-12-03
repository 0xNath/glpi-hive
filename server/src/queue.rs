//! Valkey `ai:jobs` job envelope decoding, dispatcher, and consumer loop.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use fred::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::acl::{AccessScope, Sensitivity};
use crate::config::ValkeyConfig;

/// Errors returned by job envelope parsing and dispatching.
#[derive(Debug, Error)]
pub enum QueueError {
    #[error("invalid JSON job envelope: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported schema_version: {0}")]
    UnsupportedSchema(u32),
    #[error("job_type must not be empty")]
    EmptyJobType,
    #[error("no handler registered for job_type '{0}'")]
    UnknownJobType(String),
    #[error("job handler failed: {0}")]
    Handler(String),
    #[error("Valkey queue error: {0}")]
    Valkey(String),
}

/// Normalized job envelope produced by `GlpiPlugin\Hive\JobQueue`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobEnvelope {
    pub schema_version: u32,
    pub job_id: String,
    pub job_type: String,
    #[serde(default)]
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub created_at: String,
    pub caller_scope: AccessScope,
    #[serde(default)]
    pub payload: Value,
}

impl JobEnvelope {
    /// Parse and validate a raw JSON job envelope.
    pub fn from_json(raw: &str) -> Result<Self, QueueError> {
        let env: Self = serde_json::from_str(raw)?;
        if env.schema_version != 1 {
            return Err(QueueError::UnsupportedSchema(env.schema_version));
        }
        if env.job_type.trim().is_empty() {
            return Err(QueueError::EmptyJobType);
        }
        Ok(env)
    }
}

pub type BoxJobFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, QueueError>> + Send + 'a>>;

/// Async handler for a specific `job_type`.
pub trait JobHandler: Send + Sync {
    fn handle<'a>(&'a self, envelope: &'a JobEnvelope) -> BoxJobFuture<'a>;
}

/// Dispatches decoded [`JobEnvelope`]s to registered handlers by `job_type`.
#[derive(Default)]
pub struct JobDispatcher {
    handlers: HashMap<String, Arc<dyn JobHandler>>,
}

impl JobDispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<H: JobHandler + 'static>(&mut self, job_type: impl Into<String>, handler: H) {
        self.handlers.insert(job_type.into(), Arc::new(handler));
    }

    pub async fn dispatch_raw(&self, raw_json: &str) -> Result<Value, QueueError> {
        let envelope = JobEnvelope::from_json(raw_json)?;
        let Some(handler) = self.handlers.get(&envelope.job_type) else {
            return Err(QueueError::UnknownJobType(envelope.job_type));
        };
        handler.handle(&envelope).await
    }
}

/// Valkey `BRPOP` consumer loop for `ai:jobs` with dead-letter fallback (`ai:jobs:dead`).
pub struct QueueConsumer {
    client: Client,
    config: ValkeyConfig,
    dispatcher: Arc<JobDispatcher>,
}

impl QueueConsumer {
    pub fn new(client: Client, config: ValkeyConfig, dispatcher: Arc<JobDispatcher>) -> Self {
        Self {
            client,
            config,
            dispatcher,
        }
    }

    /// Run the consumer loop until `shutdown_rx` signals `true`.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), QueueError> {
        info!(
            queue = %self.config.queue_key,
            dead_letter = %self.config.dead_letter_key,
            "starting Valkey job queue consumer"
        );

        loop {
            if *shutdown_rx.borrow() {
                info!("queue consumer shutting down cleanly");
                return Ok(());
            }

            let pop_fut = self.client.brpop::<Option<(String, String)>, _>(
                self.config.queue_key.as_str(),
                self.config.brpop_timeout_secs as f64,
            );

            let popped = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("queue consumer received shutdown signal");
                        return Ok(());
                    }
                    continue;
                }
                res = pop_fut => res,
            };

            match popped {
                Ok(Some((_key, raw))) => {
                    if let Err(err) = self.dispatcher.dispatch_raw(&raw).await {
                        warn!(error = %err, "job dispatch failed; pushing to dead-letter list");
                        let _: Result<i64, _> = self
                            .client
                            .lpush(self.config.dead_letter_key.as_str(), raw)
                            .await;
                    }
                }
                Ok(None) => {
                    // Timeout elapsed with no jobs; loop and check shutdown flag.
                }
                Err(err) => {
                    error!(error = %err, "Valkey BRPOP error; backing off briefly");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    struct EchoHandler;

    impl JobHandler for EchoHandler {
        fn handle<'a>(&'a self, envelope: &'a JobEnvelope) -> BoxJobFuture<'a> {
            Box::pin(async move {
                Ok(json!({
                    "job_id": envelope.job_id,
                    "user_id": envelope.caller_scope.user_id,
                }))
            })
        }
    }

    #[tokio::test]
    async fn parses_and_dispatches_valid_job_envelope() {
        let mut dispatcher = JobDispatcher::new();
        dispatcher.register("ticket.mention", EchoHandler);

        let raw = r#"{
            "schema_version": 1,
            "job_id": "job-42",
            "job_type": "ticket.mention",
            "sensitivity": "restricted",
            "created_at": "2026-12-03T23:00:00Z",
            "caller_scope": {
                "user_id": 7,
                "entities": [1, 2],
                "groups": [10],
                "can_see_private": true,
                "is_technician": true
            },
            "payload": { "ticket_id": 500 }
        }"#;

        let out = dispatcher.dispatch_raw(raw).await.expect("dispatch ok");
        assert_eq!(out["job_id"], "job-42");
        assert_eq!(out["user_id"], 7);
    }

    #[test]
    fn rejects_unsupported_schema_and_empty_job_type() {
        let bad_schema = r#"{
            "schema_version": 99,
            "job_id": "j1",
            "job_type": "ticket.mention",
            "caller_scope": {"user_id": 1, "entities": [1]}
        }"#;
        assert!(matches!(
            JobEnvelope::from_json(bad_schema),
            Err(QueueError::UnsupportedSchema(99))
        ));

        let empty_type = r#"{
            "schema_version": 1,
            "job_id": "j2",
            "job_type": "   ",
            "caller_scope": {"user_id": 1, "entities": [1]}
        }"#;
        assert!(matches!(
            JobEnvelope::from_json(empty_type),
            Err(QueueError::EmptyJobType)
        ));
    }
}
