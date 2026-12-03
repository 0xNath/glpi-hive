//! Hybrid OpenAI-compatible HTTP client (`/v1/chat/completions` streaming SSE &
//! non-streaming, `/v1/embeddings`) and sensitivity-aware router.

use std::collections::HashMap;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::acl::{Sensitivity, must_route_locally};
use crate::config::{LlmProfile, RoutingPolicy};

/// Errors returned by [`LlmRouter`] and [`OpenAiCompatClient`].
#[derive(Debug, Error)]
pub enum LlmError {
    #[error("policy requires a local LLM profile, but none is configured")]
    NoLocalProfile,
    #[error("unknown LLM profile: {0}")]
    UnknownProfile(String),
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("upstream LLM returned HTTP {status}: {body}")]
    UpstreamStatus { status: u16, body: String },
    #[error("invalid response payload: {0}")]
    InvalidResponse(String),
}

/// Selects an LLM or embedding profile based on entity and sensitivity policy.
#[derive(Debug, Clone)]
pub struct LlmRouter {
    profiles: HashMap<String, LlmProfile>,
    policy: RoutingPolicy,
}

impl LlmRouter {
    pub fn new(profiles: HashMap<String, LlmProfile>, policy: RoutingPolicy) -> Self {
        Self { profiles, policy }
    }

    fn first_local_profile(&self, preferred: &str) -> Result<&LlmProfile, LlmError> {
        if let Some(candidate) = self.profiles.get(preferred)
            && candidate.is_local
        {
            return Ok(candidate);
        }
        let mut names: Vec<&String> = self.profiles.keys().collect();
        names.sort();
        for name in names {
            let profile = &self.profiles[name];
            if profile.is_local {
                return Ok(profile);
            }
        }
        Err(LlmError::NoLocalProfile)
    }

    /// Select a chat profile enforcing local-only routing for private tickets,
    /// `Restricted` payloads, and `local_only_entities`.
    pub fn select_chat_profile(
        &self,
        entity_id: i64,
        sensitivity: Sensitivity,
        is_private_ticket: bool,
        preferred_profile: Option<&str>,
    ) -> Result<&LlmProfile, LlmError> {
        let target_name = preferred_profile.unwrap_or(&self.policy.default_chat_profile);
        if must_route_locally(entity_id, sensitivity, is_private_ticket, &self.policy) {
            return self.first_local_profile(target_name);
        }
        self.profiles
            .get(target_name)
            .ok_or_else(|| LlmError::UnknownProfile(target_name.to_owned()))
    }

    /// Select an embedding profile (defaults to local so raw document chunks stay on-prem).
    pub fn select_embedding_profile(&self, entity_id: i64) -> Result<&LlmProfile, LlmError> {
        let target_name = &self.policy.default_embedding_profile;
        if self.policy.force_local_for_embeddings
            || self.policy.local_only_entities.contains(&entity_id)
        {
            return self.first_local_profile(target_name);
        }
        self.profiles
            .get(target_name)
            .ok_or_else(|| LlmError::UnknownProfile(target_name.to_owned()))
    }
}

/// OpenAI function tool call returned by `/v1/chat/completions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type", default = "default_tool_call_type")]
    pub call_type: String,
    pub function: ToolCallFunction,
}

fn default_tool_call_type() -> String {
    "function".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCallFunction {
    pub name: String,
    /// JSON-encoded arguments string per OpenAI tool-calling spec.
    pub arguments: String,
}

/// Chat message in OpenAI `/v1/chat/completions` format (supports tool calls and tool outputs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tool_calls: Option<Vec<ToolCall>>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_owned(),
            content: content.into(),
            tool_call_id: None,
            tool_calls: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_owned(),
            content: content.into(),
            tool_call_id: None,
            tool_calls: None,
        }
    }

    pub fn tool(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".to_owned(),
            content: content.into(),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    temperature: f32,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<&'a [serde_json::Value]>,
}

/// Non-streaming chat completion response.
#[derive(Debug, Clone, Deserialize)]
pub struct ChatCompletionResponse {
    pub id: Option<String>,
    pub model: Option<String>,
    pub choices: Vec<ChatChoice>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatChoice {
    pub index: usize,
    pub message: ChatMessage,
    pub finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StreamChunk {
    choices: Vec<StreamChoice>,
}

#[derive(Debug, Deserialize)]
struct StreamChoice {
    delta: StreamDelta,
}

#[derive(Debug, Deserialize)]
struct StreamDelta {
    #[serde(default)]
    content: Option<String>,
}

#[derive(Debug, Serialize)]
struct EmbeddingRequest<'a> {
    model: &'a str,
    input: &'a [String],
}

/// Response from `/v1/embeddings`.
#[derive(Debug, Clone, Deserialize)]
pub struct EmbeddingResponse {
    pub model: Option<String>,
    pub data: Vec<EmbeddingItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EmbeddingItem {
    pub index: usize,
    pub embedding: Vec<f32>,
}

/// Async OpenAI-compatible HTTP client supporting both local (Ollama/vLLM/llama.cpp)
/// and cloud (Mistral/Azure OpenAI/OpenAI) endpoints.
#[derive(Debug, Clone)]
pub struct OpenAiCompatClient {
    http: Client,
}

impl Default for OpenAiCompatClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenAiCompatClient {
    pub fn new() -> Self {
        let http = Client::builder()
            .user_agent("glpi-hive/0.1")
            .build()
            .expect("build reqwest client");
        Self { http }
    }

    fn endpoint_url(profile: &LlmProfile, path: &str) -> String {
        format!("{}{}", profile.base_url.trim_end_matches('/'), path)
    }

    fn apply_auth(req: reqwest::RequestBuilder, profile: &LlmProfile) -> reqwest::RequestBuilder {
        if let Some(key) = profile.api_key.as_deref().filter(|k| !k.is_empty()) {
            req.bearer_auth(key)
        } else {
            req
        }
    }

    /// Perform a non-streaming `/chat/completions` call.
    pub async fn chat_completions(
        &self,
        profile: &LlmProfile,
        messages: &[ChatMessage],
        temperature: f32,
    ) -> Result<ChatCompletionResponse, LlmError> {
        self.chat_completions_with_tools(profile, messages, temperature, None)
            .await
    }

    /// Perform a non-streaming `/chat/completions` call with optional OpenAI tool definitions.
    pub async fn chat_completions_with_tools(
        &self,
        profile: &LlmProfile,
        messages: &[ChatMessage],
        temperature: f32,
        tools: Option<&[serde_json::Value]>,
    ) -> Result<ChatCompletionResponse, LlmError> {
        let url = Self::endpoint_url(profile, "/chat/completions");
        let body = ChatCompletionRequest {
            model: &profile.model,
            messages,
            temperature,
            stream: false,
            tools: tools.filter(|t| !t.is_empty()),
        };

        let req = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .json(&body);
        let resp = Self::apply_auth(req, profile).send().await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(LlmError::UpstreamStatus { status, body: text });
        }

        resp.json::<ChatCompletionResponse>()
            .await
            .map_err(|e| LlmError::InvalidResponse(e.to_string()))
    }

    /// Perform a streaming SSE `/chat/completions` call, forwarding each non-empty delta
    /// token to `token_tx` and returning the full accumulated response text.
    pub async fn chat_completions_stream(
        &self,
        profile: &LlmProfile,
        messages: &[ChatMessage],
        temperature: f32,
        token_tx: mpsc::Sender<String>,
    ) -> Result<String, LlmError> {
        let url = Self::endpoint_url(profile, "/chat/completions");
        let body = ChatCompletionRequest {
            model: &profile.model,
            messages,
            temperature,
            stream: true,
            tools: None,
        };

        let req = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .header("Accept", "text/event-stream")
            .json(&body);
        let resp = Self::apply_auth(req, profile).send().await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(LlmError::UpstreamStatus { status, body: text });
        }

        let mut stream = resp.bytes_stream();
        let mut buffer = String::new();
        let mut accumulated = String::new();

        while let Some(chunk_res) = stream.next().await {
            let bytes = chunk_res?;
            buffer.push_str(&String::from_utf8_lossy(&bytes));

            while let Some(newline_pos) = buffer.find('\n') {
                let line = buffer[..newline_pos].trim_end_matches('\r').to_owned();
                buffer.drain(..=newline_pos);

                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let payload = data.trim();
                if payload.is_empty() {
                    continue;
                }
                if payload == "[DONE]" {
                    return Ok(accumulated);
                }

                let parsed: StreamChunk = serde_json::from_str(payload)
                    .map_err(|e| LlmError::InvalidResponse(format!("bad SSE chunk: {e}")))?;

                for choice in parsed.choices {
                    if let Some(token) = choice.delta.content
                        && !token.is_empty()
                    {
                        accumulated.push_str(&token);
                        // Ignore receiver drop (caller may have cancelled streaming).
                        let _ = token_tx.send(token).await;
                    }
                }
            }
        }

        Ok(accumulated)
    }

    /// Perform an `/embeddings` call.
    pub async fn embeddings(
        &self,
        profile: &LlmProfile,
        texts: &[String],
    ) -> Result<EmbeddingResponse, LlmError> {
        let url = Self::endpoint_url(profile, "/embeddings");
        let body = EmbeddingRequest {
            model: &profile.model,
            input: texts,
        };

        let req = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(profile.timeout_secs))
            .json(&body);
        let resp = Self::apply_auth(req, profile).send().await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(LlmError::UpstreamStatus { status, body: text });
        }

        resp.json::<EmbeddingResponse>()
            .await
            .map_err(|e| LlmError::InvalidResponse(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn hybrid_router() -> LlmRouter {
        let mut profiles = HashMap::new();
        profiles.insert(
            "local_chat".to_owned(),
            LlmProfile {
                name: "local_chat".to_owned(),
                base_url: "http://127.0.0.1:11434/v1".to_owned(),
                model: "mistral:7b".to_owned(),
                api_key: None,
                is_local: true,
                timeout_secs: 30,
            },
        );
        profiles.insert(
            "cloud_chat".to_owned(),
            LlmProfile {
                name: "cloud_chat".to_owned(),
                base_url: "https://api.mistral.ai/v1".to_owned(),
                model: "mistral-large-latest".to_owned(),
                api_key: Some("test-key".to_owned()),
                is_local: false,
                timeout_secs: 30,
            },
        );
        let policy = RoutingPolicy {
            default_chat_profile: "cloud_chat".to_owned(),
            default_embedding_profile: "local_chat".to_owned(),
            force_local_for_embeddings: true,
            force_local_for_restricted: true,
            local_only_entities: HashSet::from([42]),
        };
        LlmRouter::new(profiles, policy)
    }

    #[test]
    fn router_enforces_local_for_private_restricted_and_local_entities() {
        let router = hybrid_router();

        // Standard internal ticket -> cloud allowed
        let p = router
            .select_chat_profile(1, Sensitivity::Internal, false, None)
            .expect("cloud allowed");
        assert_eq!(p.name, "cloud_chat");

        // Private ticket -> forced local even when cloud is requested
        let p = router
            .select_chat_profile(1, Sensitivity::Internal, true, Some("cloud_chat"))
            .expect("private forced local");
        assert!(p.is_local);

        // Restricted ticket -> forced local
        let p = router
            .select_chat_profile(1, Sensitivity::Restricted, false, Some("cloud_chat"))
            .expect("restricted forced local");
        assert!(p.is_local);

        // Local-only entity -> forced local
        let p = router
            .select_chat_profile(42, Sensitivity::Public, false, Some("cloud_chat"))
            .expect("local-only entity");
        assert!(p.is_local);
    }

    #[test]
    fn router_fails_closed_when_local_required_but_missing() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "cloud_only".to_owned(),
            LlmProfile {
                name: "cloud_only".to_owned(),
                base_url: "https://api.example.com/v1".to_owned(),
                model: "cloud-model".to_owned(),
                api_key: None,
                is_local: false,
                timeout_secs: 15,
            },
        );
        let policy = RoutingPolicy {
            default_chat_profile: "cloud_only".to_owned(),
            default_embedding_profile: "cloud_only".to_owned(),
            force_local_for_embeddings: true,
            force_local_for_restricted: true,
            local_only_entities: HashSet::new(),
        };
        let router = LlmRouter::new(profiles, policy);
        let err = router
            .select_chat_profile(1, Sensitivity::Restricted, false, None)
            .unwrap_err();
        assert!(matches!(err, LlmError::NoLocalProfile));
    }

    #[tokio::test]
    async fn streams_sse_tokens_from_local_mock_tcp_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 4096];
            let _ = socket.read(&mut req_buf).await.expect("read req");

            let sse_body = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"GLPI\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n\n",
                "data: [DONE]\n\n"
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse_body.len(),
                sse_body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
            socket.shutdown().await.expect("shutdown");
        });

        let profile = LlmProfile {
            name: "mock".to_owned(),
            base_url: format!("http://{addr}/v1"),
            model: "mock-model".to_owned(),
            api_key: None,
            is_local: true,
            timeout_secs: 5,
        };
        let client = OpenAiCompatClient::new();
        let (tx, mut rx) = mpsc::channel(16);
        let messages = vec![ChatMessage::user("Say hi")];

        let full = client
            .chat_completions_stream(&profile, &messages, 0.1, tx)
            .await
            .expect("stream succeeds");

        let mut received = Vec::new();
        while let Some(tok) = rx.recv().await {
            received.push(tok);
        }

        server_task.await.expect("server task");
        assert_eq!(received, vec!["Hello ", "GLPI", "!"]);
        assert_eq!(full, "Hello GLPI!");
    }

    #[tokio::test]
    async fn non_streaming_chat_and_embeddings_work_against_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut req_buf = [0u8; 4096];
                let n = socket.read(&mut req_buf).await.expect("read req");
                let req_str = String::from_utf8_lossy(&req_buf[..n]);

                let body = if req_str.starts_with("POST /v1/embeddings ") {
                    r#"{"model":"nomic","data":[{"index":0,"embedding":[0.1,0.2,0.3]}]}"#
                } else {
                    r#"{"id":"chat-1","model":"mistral","choices":[{"index":0,"message":{"role":"assistant","content":"Done."},"finish_reason":"stop"}]}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.expect("write");
                socket.shutdown().await.expect("shutdown");
            }
        });

        let profile = LlmProfile {
            name: "mock".to_owned(),
            base_url: format!("http://{addr}/v1"),
            model: "mock-model".to_owned(),
            api_key: None,
            is_local: true,
            timeout_secs: 5,
        };
        let client = OpenAiCompatClient::new();

        let chat = client
            .chat_completions(&profile, &[ChatMessage::user("Ping")], 0.2)
            .await
            .expect("chat ok");
        assert_eq!(chat.choices[0].message.content, "Done.");

        let emb = client
            .embeddings(&profile, &["hello".to_owned()])
            .await
            .expect("embeddings ok");
        assert_eq!(emb.data[0].embedding, vec![0.1, 0.2, 0.3]);

        server_task.await.expect("server task");
    }
}
