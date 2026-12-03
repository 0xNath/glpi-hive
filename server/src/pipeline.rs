//! End-to-end AI job processing pipeline for `glpi-hive`.
//!
//! Orchestrates:
//! `JobEnvelope` -> FinOps `QuotaTracker` check -> `acl::redact_secrets` ->
//! ACL-filtered `rag::InMemoryChunkStore::search` -> hybrid `LlmRouter` selection ->
//! SSE streaming to `RealtimeBridge` (`shared_draft` mode) OR bounded tool-calling loop
//! (**hard cap: [`MAX_TOOL_ITERATIONS`] = 5**) -> structured [`JobOutcome`] + summary cache.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::acl::redact_secrets;
use crate::llm::{ChatMessage, LlmError, LlmRouter, OpenAiCompatClient};
use crate::queue::JobEnvelope;
use crate::quota::{QuotaError, QuotaTracker, SummaryCache, SummaryCacheKey};
use crate::rag::InMemoryChunkStore;
use crate::realtime_bridge::{DraftStore, RealtimeBridge};
use crate::tools::{ApprovalToken, AuditRecord, ToolError, ToolExecutionStatus, ToolRegistry};
use crate::tools_exec::{DynatraceExecutor, N8nExecutor, dispatch_live_tool};

/// Hard safety cap on consecutive tool-calling iterations per AI job.
pub const MAX_TOOL_ITERATIONS: usize = 5;

/// Output mode derived from `JobEnvelope::job_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineMode {
    SharedDraft,
    PrivateFollowup,
    CopilotReply,
    SmartMailSummary,
    TechnicianDigest,
    SelfServiceDeflect,
}

impl PipelineMode {
    pub fn from_job_type(job_type: &str) -> Result<Self, PipelineError> {
        match job_type {
            "ticket.draft" => Ok(Self::SharedDraft),
            "ticket.mention" => Ok(Self::PrivateFollowup),
            "ticket.copilot" => Ok(Self::CopilotReply),
            "mail.summary" => Ok(Self::SmartMailSummary),
            "mail.digest" => Ok(Self::TechnicianDigest),
            "ticket.deflect" => Ok(Self::SelfServiceDeflect),
            other => Err(PipelineError::UnsupportedJobType(other.to_owned())),
        }
    }
}

/// Suggestion returned by self-service ticket deflection (public KB + authorized entity docs only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeflectionSuggestion {
    pub source_id: String,
    pub title: String,
    pub url_or_path: String,
    pub excerpt: String,
    pub score: f32,
}

/// Self-service ticket deflection handler: searches ONLY `Visibility::Public` chunks
/// in the requester's authorized GLPI entities (forces `is_technician = false`,
/// `can_see_private = false` so internal/private docs can never leak).
pub fn deflect_query(
    query: &str,
    caller_scope: &crate::acl::AccessScope,
    rag: &InMemoryChunkStore,
    top_k: usize,
) -> Vec<DeflectionSuggestion> {
    let public_only_scope = crate::acl::AccessScope {
        user_id: caller_scope.user_id,
        entities: caller_scope.entities.clone(),
        groups: caller_scope.groups.clone(),
        can_see_private: false,
        is_technician: false,
    };

    let safe_query = redact_secrets(query);
    rag.search(&safe_query, None, &public_only_scope, top_k)
        .into_iter()
        .map(|hit| DeflectionSuggestion {
            source_id: hit.item.source_id,
            title: hit.item.title,
            url_or_path: hit.item.url_or_path,
            excerpt: hit.item.chunk.text,
            score: hit.score,
        })
        .collect()
}

/// Errors returned by [`JobPipeline::process`].
#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("unsupported job_type: '{0}'")]
    UnsupportedJobType(String),
    #[error("quota exceeded: {0}")]
    Quota(#[from] QuotaError),
    #[error("LLM error: {0}")]
    Llm(#[from] LlmError),
    #[error("tool error: {0}")]
    Tool(#[from] ToolError),
    #[error("tool-calling loop exceeded hard cap of {0} iterations")]
    ToolLoopExceeded(usize),
}

/// Structured output returned by [`JobPipeline::process`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobOutcome {
    pub job_id: String,
    pub mode: PipelineMode,
    pub content: String,
    pub profile_used: String,
    pub rag_sources: Vec<String>,
    pub tool_calls_executed: usize,
    pub pending_approvals: Vec<AuditRecord>,
    pub cache_hit: bool,
    pub estimated_tokens: u64,
}

/// End-to-end job processor combining quota, RAG, hybrid LLM, streaming drafts, and tools.
pub struct JobPipeline<S: DraftStore> {
    pub router: LlmRouter,
    pub llm: OpenAiCompatClient,
    pub rag: InMemoryChunkStore,
    pub realtime: RealtimeBridge<S>,
    pub tools: ToolRegistry,
    pub dynatrace: Option<DynatraceExecutor>,
    pub n8n: Option<N8nExecutor>,
    pub quotas: QuotaTracker,
    pub summary_cache: SummaryCache,
}

impl<S: DraftStore> JobPipeline<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        router: LlmRouter,
        llm: OpenAiCompatClient,
        rag: InMemoryChunkStore,
        realtime: RealtimeBridge<S>,
        tools: ToolRegistry,
        dynatrace: Option<DynatraceExecutor>,
        n8n: Option<N8nExecutor>,
        quotas: QuotaTracker,
        summary_cache: SummaryCache,
    ) -> Self {
        Self {
            router,
            llm,
            rag,
            realtime,
            tools,
            dynatrace,
            n8n,
            quotas,
            summary_cache,
        }
    }

    fn estimate_tokens(text: &str) -> u64 {
        ((text.len() as u64) / 4).max(1)
    }

    fn primary_entity(envelope: &JobEnvelope) -> i64 {
        envelope
            .payload
            .get("entity_id")
            .and_then(Value::as_i64)
            .or_else(|| envelope.caller_scope.entities.iter().copied().min())
            .unwrap_or(0)
    }

    fn caller_profiles(envelope: &JobEnvelope) -> HashSet<String> {
        envelope
            .payload
            .get("caller_profiles")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn approval_tokens(envelope: &JobEnvelope) -> Vec<ApprovalToken> {
        envelope
            .payload
            .get("approvals")
            .and_then(|v| serde_json::from_value::<Vec<ApprovalToken>>(v.clone()).ok())
            .unwrap_or_default()
    }

    /// Process a single [`JobEnvelope`] end-to-end.
    pub async fn process(&mut self, envelope: &JobEnvelope) -> Result<JobOutcome, PipelineError> {
        let mode = PipelineMode::from_job_type(&envelope.job_type)?;
        let ticket_id = envelope
            .payload
            .get("ticket_id")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let is_private = envelope
            .payload
            .get("is_private")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let entity_id = Self::primary_entity(envelope);

        // 1. Check summary cache for `mail.summary` before spending quota or calling LLM.
        if mode == PipelineMode::SmartMailSummary {
            let date_mod = envelope
                .payload
                .get("date_mod")
                .and_then(Value::as_str)
                .unwrap_or("");
            let audience = envelope
                .payload
                .get("audience")
                .and_then(Value::as_str)
                .unwrap_or("requester");
            if ticket_id > 0 && !date_mod.is_empty() {
                let cache_key = SummaryCacheKey {
                    ticket_id,
                    date_mod: date_mod.to_owned(),
                    audience: audience.to_owned(),
                };
                if let Some(cached) = self.summary_cache.get(&cache_key) {
                    return Ok(JobOutcome {
                        job_id: envelope.job_id.clone(),
                        mode,
                        content: cached.to_owned(),
                        profile_used: "cache".to_owned(),
                        rag_sources: Vec::new(),
                        tool_calls_executed: 0,
                        pending_approvals: Vec::new(),
                        cache_hit: true,
                        estimated_tokens: 0,
                    });
                }
            }
        }

        // 2. Redact prompt secrets BEFORE RAG search or LLM submission.
        let raw_prompt = envelope
            .payload
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("");
        let redacted_prompt = redact_secrets(raw_prompt);
        let estimated_in = Self::estimate_tokens(&redacted_prompt);

        // 3. FinOps quota check.
        let day = QuotaTracker::current_utc_day();
        self.quotas
            .check_budget(day, entity_id, envelope.caller_scope.user_id, estimated_in)?;

        // 4. ACL-filtered RAG retrieval (unauthorized chunks never enter the prompt).
        let rag_hits = self
            .rag
            .search(&redacted_prompt, None, &envelope.caller_scope, 4);
        let rag_sources: Vec<String> = rag_hits
            .iter()
            .map(|h| h.item.url_or_path.clone())
            .collect();

        let mut system_prompt = match mode {
            PipelineMode::SharedDraft => {
                "You are GLPI Hive drafting a technician reply. Be concise and accurate.".to_owned()
            }
            PipelineMode::PrivateFollowup => {
                "You are GLPI Hive writing a private technical analysis followup.".to_owned()
            }
            PipelineMode::CopilotReply => {
                "You are GLPI Hive Copilot answering a technician's question.".to_owned()
            }
            PipelineMode::SmartMailSummary => {
                let audience = envelope
                    .payload
                    .get("audience")
                    .and_then(Value::as_str)
                    .unwrap_or("requester");
                format!("Summarize this GLPI ticket clearly for a {audience} email notification.")
            }
            PipelineMode::TechnicianDigest => {
                "Produce a concise technician digest highlighting SLA risks and recurring incidents."
                    .to_owned()
            }
            PipelineMode::SelfServiceDeflect => {
                let suggestions = deflect_query(&redacted_prompt, &envelope.caller_scope, &self.rag, 3);
                let rag_sources = suggestions.iter().map(|s| s.url_or_path.clone()).collect();
                let content = serde_json::to_string(&suggestions).unwrap_or_else(|_| "[]".to_owned());
                return Ok(JobOutcome {
                    job_id: envelope.job_id.clone(),
                    mode,
                    content,
                    profile_used: "rag-only".to_owned(),
                    rag_sources,
                    tool_calls_executed: 0,
                    pending_approvals: Vec::new(),
                    cache_hit: false,
                    estimated_tokens: 0,
                });
            }
        };

        if !rag_hits.is_empty() {
            system_prompt.push_str("\n\nAuthorized context:\n");
            for hit in &rag_hits {
                system_prompt
                    .push_str(&format!("- [{}] {}\n", hit.item.title, hit.item.chunk.text));
            }
        }

        // 5. Hybrid LLM routing (private/restricted tickets and local-only entities stay local).
        let preferred = envelope
            .payload
            .get("preferred_profile")
            .and_then(Value::as_str);
        let profile = self
            .router
            .select_chat_profile(entity_id, envelope.sensitivity, is_private, preferred)?
            .clone();

        let mut messages = vec![
            ChatMessage::system(system_prompt),
            ChatMessage::user(redacted_prompt),
        ];

        // 6A. Streaming path for `shared_draft` mode via `glpi-realtime`.
        if mode == PipelineMode::SharedDraft {
            let room = envelope
                .payload
                .get("room")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("ticket:{ticket_id}"));

            let (tx, mut rx) = mpsc::channel::<String>(32);
            let llm_client = self.llm.clone();
            let prof_clone = profile.clone();
            let msgs_clone = messages.clone();

            let stream_handle = tokio::spawn(async move {
                llm_client
                    .chat_completions_stream(&prof_clone, &msgs_clone, 0.2, tx)
                    .await
            });

            let mut accumulated = String::new();
            while let Some(token) = rx.recv().await {
                accumulated.push_str(&token);
                self.realtime
                    .publish_chunk(&room, &envelope.job_id, &accumulated, true)
                    .await;
            }

            let final_text = stream_handle
                .await
                .map_err(|e| PipelineError::Llm(LlmError::InvalidResponse(e.to_string())))??;
            self.realtime
                .finalize_draft(&room, &envelope.job_id, &final_text, true)
                .await;

            let total_tokens = estimated_in + Self::estimate_tokens(&final_text);
            self.quotas
                .record_usage(day, entity_id, envelope.caller_scope.user_id, total_tokens);

            return Ok(JobOutcome {
                job_id: envelope.job_id.clone(),
                mode,
                content: final_text,
                profile_used: profile.name,
                rag_sources,
                tool_calls_executed: 0,
                pending_approvals: Vec::new(),
                cache_hit: false,
                estimated_tokens: total_tokens,
            });
        }

        // 6B. Non-streaming path with bounded tool-calling loop (hard cap: MAX_TOOL_ITERATIONS = 5).
        let caller_profiles = Self::caller_profiles(envelope);
        let approvals = Self::approval_tokens(envelope);
        let allowed_tools = self
            .tools
            .list_openai_tools(&envelope.caller_scope, &caller_profiles);

        let mut tool_iterations = 0usize;
        let mut tool_calls_executed = 0usize;
        let mut pending_approvals: Vec<AuditRecord> = Vec::new();
        let mut total_tokens = estimated_in;

        let final_content = loop {
            let resp = self
                .llm
                .chat_completions_with_tools(&profile, &messages, 0.2, Some(&allowed_tools))
                .await?;
            let choice = resp.choices.into_iter().next().ok_or_else(|| {
                PipelineError::Llm(LlmError::InvalidResponse(
                    "LLM returned zero choices".to_owned(),
                ))
            })?;

            total_tokens += Self::estimate_tokens(&choice.message.content);

            let tool_calls = choice.message.tool_calls.clone().unwrap_or_default();
            if tool_calls.is_empty() {
                break choice.message.content;
            }

            tool_iterations += 1;
            if tool_iterations > MAX_TOOL_ITERATIONS {
                return Err(PipelineError::ToolLoopExceeded(MAX_TOOL_ITERATIONS));
            }

            messages.push(choice.message);

            for call in tool_calls {
                let parsed_args: Value =
                    serde_json::from_str(&call.function.arguments).unwrap_or_else(|_| json!({}));
                let matching_approval = approvals
                    .iter()
                    .find(|tok| tok.tool_name == call.function.name && tok.ticket_id == ticket_id);

                let exec_res = dispatch_live_tool(
                    &mut self.tools,
                    self.dynatrace.as_ref(),
                    self.n8n.as_ref(),
                    &call.function.name,
                    &parsed_args,
                    &envelope.caller_scope,
                    ticket_id,
                    &caller_profiles,
                    matching_approval,
                )
                .await;

                let tool_msg_content = match exec_res {
                    Ok(res) if res.status == ToolExecutionStatus::Executed => {
                        tool_calls_executed += 1;
                        let out = res.output.unwrap_or(Value::Null);
                        redact_secrets(&out.to_string())
                    }
                    Ok(res) => {
                        pending_approvals.push(res.audit.clone());
                        json!({
                            "status": "pending_approval",
                            "tool_name": res.audit.tool_name,
                            "arguments_hash": res.audit.arguments_hash,
                            "reason": res.audit.reason,
                        })
                        .to_string()
                    }
                    Err(err) => json!({ "status": "denied", "error": err.to_string() }).to_string(),
                };

                total_tokens += Self::estimate_tokens(&tool_msg_content);
                messages.push(ChatMessage::tool(call.id, tool_msg_content));
            }
        };

        self.quotas
            .record_usage(day, entity_id, envelope.caller_scope.user_id, total_tokens);

        // 7. Store generated `mail.summary` in cache keyed by `(ticket_id, date_mod, audience)`.
        if mode == PipelineMode::SmartMailSummary {
            let date_mod = envelope
                .payload
                .get("date_mod")
                .and_then(Value::as_str)
                .unwrap_or("");
            let audience = envelope
                .payload
                .get("audience")
                .and_then(Value::as_str)
                .unwrap_or("requester");
            if ticket_id > 0 && !date_mod.is_empty() {
                self.summary_cache.put(
                    SummaryCacheKey {
                        ticket_id,
                        date_mod: date_mod.to_owned(),
                        audience: audience.to_owned(),
                    },
                    final_content.clone(),
                );
            }
        }

        Ok(JobOutcome {
            job_id: envelope.job_id.clone(),
            mode,
            content: final_content,
            profile_used: profile.name,
            rag_sources,
            tool_calls_executed,
            pending_approvals,
            cache_hit: false,
            estimated_tokens: total_tokens,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::acl::{AccessScope, Sensitivity};
    use crate::config::{LlmProfile, RealtimeConfig, RoutingPolicy};
    use crate::quota::QuotaPolicy;
    use crate::realtime_bridge::{
        BoxFuture, BridgeError, DRAFT_CHANGE_CHANNEL, validate_rt_ai_key,
    };
    use crate::tools::{
        ToolRisk, build_dynatrace_readonly_tools, build_n8n_workflow_tool, canonical_arguments_hash,
    };
    use crate::tools_exec::DEFAULT_MAX_RESPONSE_BYTES;

    #[derive(Default, Clone)]
    struct CaptureDraftStore {
        writes: Arc<Mutex<Vec<(String, String)>>>,
        published: Arc<Mutex<Vec<String>>>,
    }

    impl DraftStore for CaptureDraftStore {
        fn set_ex<'a>(
            &'a self,
            key: &'a str,
            value: &'a str,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                validate_rt_ai_key(key)?;
                self.writes
                    .lock()
                    .unwrap()
                    .push((key.to_owned(), value.to_owned()));
                Ok(())
            })
        }

        fn sadd_ex<'a>(
            &'a self,
            list_key: &'a str,
            _member: &'a str,
            _ttl: u64,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move { validate_rt_ai_key(list_key) })
        }

        fn publish<'a>(
            &'a self,
            channel: &'a str,
            payload: &'a str,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move {
                assert_eq!(channel, DRAFT_CHANGE_CHANNEL);
                self.published.lock().unwrap().push(payload.to_owned());
                Ok(())
            })
        }

        fn del<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move { validate_rt_ai_key(key) })
        }

        fn srem<'a>(
            &'a self,
            list_key: &'a str,
            _member: &'a str,
        ) -> BoxFuture<'a, Result<(), BridgeError>> {
            Box::pin(async move { validate_rt_ai_key(list_key) })
        }
    }

    fn make_router(base_url: String) -> LlmRouter {
        let mut profiles = HashMap::new();
        profiles.insert(
            "local_chat".to_owned(),
            LlmProfile {
                name: "local_chat".to_owned(),
                base_url,
                model: "mock-local".to_owned(),
                api_key: None,
                is_local: true,
                timeout_secs: 5,
            },
        );
        LlmRouter::new(profiles, RoutingPolicy::default())
    }

    fn tech_scope() -> AccessScope {
        AccessScope {
            user_id: 7,
            entities: HashSet::from([1]),
            groups: HashSet::from([10]),
            can_see_private: true,
            is_technician: true,
        }
    }

    #[tokio::test]
    async fn streams_shared_draft_to_realtime_bridge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"Checking \"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"VPN logs.\"}}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let store = CaptureDraftStore::default();
        let mut pipeline = JobPipeline::new(
            make_router(format!("http://{addr}/v1")),
            OpenAiCompatClient::new(),
            InMemoryChunkStore::new(),
            RealtimeBridge::new(
                RealtimeConfig {
                    enabled: true,
                    ..Default::default()
                },
                store.clone(),
            ),
            ToolRegistry::new(),
            None,
            None,
            QuotaTracker::new(QuotaPolicy::default()),
            SummaryCache::new(600, 100),
        );

        let env = JobEnvelope {
            schema_version: 1,
            job_id: "draft-1".to_owned(),
            job_type: "ticket.draft".to_owned(),
            sensitivity: Sensitivity::Internal,
            created_at: "2026-12-03T23:00:00Z".to_owned(),
            caller_scope: tech_scope(),
            payload: json!({
                "ticket_id": 42,
                "room": "ticket:42",
                "prompt": "Draft a reply for VPN failure"
            }),
        };

        let out = pipeline.process(&env).await.expect("draft ok");
        assert_eq!(out.content, "Checking VPN logs.");
        assert_eq!(out.mode, PipelineMode::SharedDraft);
        assert_eq!(store.writes.lock().unwrap().len(), 3); // 2 chunks + 1 finalize
        assert_eq!(
            store.writes.lock().unwrap()[0].0,
            "rt:d:ticket:42:followup:ai-draft-1"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn executes_dynatrace_readonly_and_gates_n8n_action_with_hitl() {
        // Mock Dynatrace server
        let dt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dt_addr = dt_listener.local_addr().unwrap();
        let dt_server = tokio::spawn(async move {
            let (mut sock, _) = dt_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"problems":[{"problemId":"P-42","title":"Nginx 502"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // Mock n8n server (should be hit ONLY once, on the approved second run!)
        let n8n_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let n8n_addr = n8n_listener.local_addr().unwrap();
        let n8n_hits = Arc::new(AtomicUsize::new(0));
        let n8n_hits_srv = n8n_hits.clone();
        let n8n_server = tokio::spawn(async move {
            let (mut sock, _) = n8n_listener.accept().await.unwrap();
            n8n_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"restarted":"nginx"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // Mock LLM server:
        // Call 1 -> calls dynatrace_list_problems
        // Call 2 -> calls n8n_restart (unapproved -> pending_approval)
        // Call 3 -> final answer noting approval needed
        // Call 4 -> calls n8n_restart (now approved -> executed!)
        // Call 5 -> final answer confirming restart
        let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let llm_server = tokio::spawn(async move {
            let responses = [
                r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"dynatrace_list_problems","arguments":"{\"from\":\"now-1h\"}"}}]}}]}"#,
                r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"id":"c2","type":"function","function":{"name":"n8n_restart","arguments":"{\"host\":\"web-01\"}"}}]}}]}"#,
                r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"Found P-42. Waiting for HITL approval to restart web-01."}}]}"#,
                r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"id":"c3","type":"function","function":{"name":"n8n_restart","arguments":"{\"host\":\"web-01\"}"}}]}}]}"#,
                r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"Restarted nginx on web-01."}}]}"#,
            ];
            for body in responses {
                let (mut sock, _) = llm_listener.accept().await.unwrap();
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let mut registry = ToolRegistry::new();
        for dt_spec in build_dynatrace_readonly_tools(HashSet::from([1]), HashSet::new()) {
            registry.register_spec(dt_spec);
        }
        registry.register_spec(
            build_n8n_workflow_tool(
                "n8n_restart",
                "Restart nginx",
                format!("http://{n8n_addr}/webhook/restart"),
                ToolRisk::Action,
                json!({
                    "type": "object",
                    "properties": {"host": {"type": "string"}},
                    "required": ["host"],
                    "additionalProperties": false
                }),
                HashSet::from([1]),
                HashSet::from(["Technician".to_owned()]),
                false,
            )
            .unwrap(),
        );

        let mut pipeline = JobPipeline::new(
            make_router(format!("http://{llm_addr}/v1")),
            OpenAiCompatClient::new(),
            InMemoryChunkStore::new(),
            RealtimeBridge::new(RealtimeConfig::default(), CaptureDraftStore::default()),
            registry,
            Some(DynatraceExecutor::new(
                format!("http://{dt_addr}"),
                None,
                5,
                DEFAULT_MAX_RESPONSE_BYTES,
            )),
            Some(N8nExecutor::new(None, None, 5, DEFAULT_MAX_RESPONSE_BYTES)),
            QuotaTracker::new(QuotaPolicy::default()),
            SummaryCache::new(600, 100),
        );

        // Run 1: without HITL approval -> Dynatrace executes, n8n pauses as pending_approval
        let env1 = JobEnvelope {
            schema_version: 1,
            job_id: "job-1".to_owned(),
            job_type: "ticket.mention".to_owned(),
            sensitivity: Sensitivity::Internal,
            created_at: "2026-12-03T23:00:00Z".to_owned(),
            caller_scope: tech_scope(),
            payload: json!({
                "ticket_id": 100,
                "caller_profiles": ["Technician"],
                "prompt": "Check Dynatrace and restart web-01"
            }),
        };
        let out1 = pipeline.process(&env1).await.expect("run 1 ok");
        assert_eq!(out1.tool_calls_executed, 1);
        assert_eq!(out1.pending_approvals.len(), 1);
        assert_eq!(out1.pending_approvals[0].tool_name, "n8n_restart");
        assert_eq!(n8n_hits.load(Ordering::SeqCst), 0);

        // Run 2: with bound ApprovalToken -> n8n executes!
        let approval = ApprovalToken {
            approval_id: "appr-100".to_owned(),
            approved_by_user_id: 7,
            ticket_id: 100,
            tool_name: "n8n_restart".to_owned(),
            arguments_hash: canonical_arguments_hash(&json!({"host": "web-01"})),
        };
        let env2 = JobEnvelope {
            schema_version: 1,
            job_id: "job-2".to_owned(),
            job_type: "ticket.mention".to_owned(),
            sensitivity: Sensitivity::Internal,
            created_at: "2026-12-03T23:01:00Z".to_owned(),
            caller_scope: tech_scope(),
            payload: json!({
                "ticket_id": 100,
                "caller_profiles": ["Technician"],
                "approvals": [approval],
                "prompt": "Execute approved restart on web-01"
            }),
        };
        let out2 = pipeline.process(&env2).await.expect("run 2 ok");
        assert_eq!(out2.tool_calls_executed, 1);
        assert!(out2.pending_approvals.is_empty());
        assert_eq!(out2.content, "Restarted nginx on web-01.");
        assert_eq!(n8n_hits.load(Ordering::SeqCst), 1);

        dt_server.await.unwrap();
        n8n_server.await.unwrap();
        llm_server.await.unwrap();
    }

    #[tokio::test]
    async fn enforces_hard_cap_of_5_tool_iterations_and_summary_cache_hit() {
        let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let llm_calls = Arc::new(AtomicUsize::new(0));
        let llm_calls_srv = llm_calls.clone();

        let server = tokio::spawn(async move {
            // 1 call for mail.summary + 6 calls returning tool_calls (exceeds cap of 5)
            for i in 0..7 {
                let (mut sock, _) = llm_listener.accept().await.unwrap();
                llm_calls_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf).await.unwrap();
                let body = if i == 0 {
                    r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"Summary for requester."}}]}"#
                } else {
                    r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"id":"loop","type":"function","function":{"name":"unknown_tool","arguments":"{}"}}]}}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let mut pipeline = JobPipeline::new(
            make_router(format!("http://{llm_addr}/v1")),
            OpenAiCompatClient::new(),
            InMemoryChunkStore::new(),
            RealtimeBridge::new(RealtimeConfig::default(), CaptureDraftStore::default()),
            ToolRegistry::new(),
            None,
            None,
            QuotaTracker::new(QuotaPolicy::default()),
            SummaryCache::new(600, 100),
        );

        // 1. First mail.summary calls LLM; second for same (ticket_id, date_mod) hits cache!
        let mail_env = JobEnvelope {
            schema_version: 1,
            job_id: "mail-1".to_owned(),
            job_type: "mail.summary".to_owned(),
            sensitivity: Sensitivity::Internal,
            created_at: "2026-12-03T23:00:00Z".to_owned(),
            caller_scope: tech_scope(),
            payload: json!({
                "ticket_id": 55,
                "date_mod": "2026-12-03 23:00:00",
                "audience": "requester",
                "prompt": "Ticket #55: VPN disconnected"
            }),
        };
        let m1 = pipeline.process(&mail_env).await.expect("mail 1");
        assert!(!m1.cache_hit);
        assert_eq!(m1.content, "Summary for requester.");

        let m2 = pipeline.process(&mail_env).await.expect("mail 2 cached");
        assert!(m2.cache_hit);
        assert_eq!(m2.content, "Summary for requester.");
        assert_eq!(llm_calls.load(Ordering::SeqCst), 1);

        // 2. Runaway tool-calling loop hits hard cap of 5
        let loop_env = JobEnvelope {
            schema_version: 1,
            job_id: "loop-1".to_owned(),
            job_type: "ticket.copilot".to_owned(),
            sensitivity: Sensitivity::Internal,
            created_at: "2026-12-03T23:00:00Z".to_owned(),
            caller_scope: tech_scope(),
            payload: json!({
                "ticket_id": 55,
                "prompt": "Trigger infinite tool loop"
            }),
        };
        let err = pipeline.process(&loop_env).await.unwrap_err();
        assert!(matches!(err, PipelineError::ToolLoopExceeded(5)));

        server.await.unwrap();
    }

    #[test]
    fn self_service_deflect_returns_only_public_authorized_chunks() {
        use crate::acl::Visibility;
        use crate::rag::{ChunkStore, ChunkerConfig, SourceMetadata, chunk_text};

        let mut store = InMemoryChunkStore::new();
        let pub_kb = chunk_text(
            "How to reset your VPN password via self-service portal",
            &SourceMetadata {
                source_id: "kb:public-vpn".to_owned(),
                title: "VPN Self-Service Guide".to_owned(),
                url_or_path: "/front/knowbaseitem.form.php?id=10".to_owned(),
                entities_id: 1,
                groups: HashSet::new(),
                visibility: Visibility::Public,
                content_hash: "p1".to_owned(),
            },
            &ChunkerConfig::default(),
        )
        .unwrap();
        store.upsert_source("kb:public-vpn", pub_kb).unwrap();

        let internal_runbook = chunk_text(
            "Internal admin VPN password reset runbook for sysadmins",
            &SourceMetadata {
                source_id: "share:internal-vpn".to_owned(),
                title: "Admin VPN Runbook".to_owned(),
                url_or_path: "sharepoint://it/vpn-admin.md".to_owned(),
                entities_id: 1,
                groups: HashSet::new(),
                visibility: Visibility::Internal,
                content_hash: "i1".to_owned(),
            },
            &ChunkerConfig::default(),
        )
        .unwrap();
        store
            .upsert_source("share:internal-vpn", internal_runbook)
            .unwrap();

        // Even if caller_scope had technician/private flags, deflect_query forces public-only!
        let suggestions = deflect_query("VPN password reset", &tech_scope(), &store, 5);
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].source_id, "kb:public-vpn");
    }
}
