//! Live HTTP executors for allowlisted Dynatrace (strictly read-only) and n8n tools.
//!
//! Security invariants:
//! - Every execution MUST pass [`ToolRegistry::authorize`] BEFORE any network request is sent.
//! - Dynatrace tools are strictly `read_only` (`GET` for API v2, read-only DQL for Grail).
//! - n8n `action` workflows require a valid bound GLPI [`ApprovalToken`].
//! - All HTTP calls enforce bounded timeouts and bounded response sizes.

use std::collections::HashSet;
use std::time::Duration;

use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::acl::AccessScope;
use crate::tools::{
    ApprovalToken, AuthorizationOutcome, ToolError, ToolExecutionResult, ToolExecutionStatus,
    ToolRegistry, ToolRisk, ToolSpec, ToolTransport,
};

/// Default HTTP timeout for external operational tool calls.
pub const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 15;

/// Default maximum HTTP response size (256 KiB) to prevent memory exhaustion.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Pure-Rust HMAC-SHA256 helper (RFC 2104) for signing n8n webhook requests.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

async fn read_bounded_json(resp: reqwest::Response, max_bytes: usize) -> Result<Value, ToolError> {
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ToolError::Execution(format!("failed to read tool response: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(ToolError::Execution(format!(
            "tool response exceeded max size ({} > {} bytes)",
            bytes.len(),
            max_bytes
        )));
    }
    if !status.is_success() {
        let preview = String::from_utf8_lossy(&bytes);
        return Err(ToolError::Execution(format!(
            "tool endpoint returned HTTP {}: {}",
            status.as_u16(),
            preview
        )));
    }
    serde_json::from_slice(&bytes)
        .or_else(|_| Ok(json!({ "text": String::from_utf8_lossy(&bytes).into_owned() })))
}

/// Read-only HTTP executor for Dynatrace API v2 (`/problems`, `/entities`, `/metrics/query`)
/// and Grail DQL (`/platform/storage/query/v1/query:execute`).
#[derive(Debug, Clone)]
pub struct DynatraceExecutor {
    base_url: String,
    api_token: Option<String>,
    timeout: Duration,
    max_response_bytes: usize,
    http: Client,
}

impl DynatraceExecutor {
    pub fn new(
        base_url: impl Into<String>,
        api_token: Option<String>,
        timeout_secs: u64,
        max_response_bytes: usize,
    ) -> Self {
        let http = Client::builder()
            .user_agent("glpi-hive/0.1")
            .build()
            .expect("build reqwest client");
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            api_token,
            timeout: Duration::from_secs(timeout_secs.max(1)),
            max_response_bytes: max_response_bytes.max(1024),
            http,
        }
    }

    fn validate_readonly_dql(query: &str) -> Result<(), ToolError> {
        let trimmed = query.trim_start().to_ascii_lowercase();
        if trimmed.starts_with("fetch ")
            || trimmed.starts_with("timeseries ")
            || trimmed.starts_with("data ")
        {
            Ok(())
        } else {
            Err(ToolError::Validation(
                "Dynatrace Grail DQL query must be read-only (starting with fetch, timeseries, or data)"
                    .to_owned(),
            ))
        }
    }

    /// Execute an already-authorized Dynatrace read-only [`ToolSpec`].
    pub async fn execute_spec(
        &self,
        spec: &ToolSpec,
        arguments: &Value,
    ) -> Result<Value, ToolError> {
        if !spec.transport.is_dynatrace() || spec.risk != ToolRisk::ReadOnly {
            return Err(ToolError::NotAllowed(format!(
                "DynatraceExecutor only accepts read_only Dynatrace tools (got '{}')",
                spec.name
            )));
        }

        let url = format!("{}{}", self.base_url, spec.endpoint);
        let mut req = match spec.transport {
            ToolTransport::DynatraceApiV2 => {
                let mut query_pairs: Vec<(String, String)> = Vec::new();
                if let Some(map) = arguments.as_object() {
                    for (k, v) in map {
                        if let Some(s) = v.as_str() {
                            query_pairs.push((k.clone(), s.to_owned()));
                        } else {
                            query_pairs.push((k.clone(), v.to_string()));
                        }
                    }
                }
                self.http.get(&url).query(&query_pairs)
            }
            ToolTransport::DynatraceGrailDql => {
                let query = arguments
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ToolError::Validation("missing DQL 'query' string".to_owned())
                    })?;
                Self::validate_readonly_dql(query)?;
                self.http.post(&url).json(arguments)
            }
            _ => unreachable!("checked above"),
        };

        req = req.timeout(self.timeout);
        if let Some(token) = self.api_token.as_deref().filter(|t| !t.is_empty()) {
            req = req.header("Authorization", format!("Api-Token {token}"));
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ToolError::Execution(format!("Dynatrace HTTP error: {e}")))?;

        read_bounded_json(resp, self.max_response_bytes).await
    }
}

/// HTTP webhook executor for allowlisted n8n workflows with optional Bearer & HMAC-SHA256 auth.
#[derive(Debug, Clone)]
pub struct N8nExecutor {
    bearer_token: Option<String>,
    hmac_secret: Option<String>,
    timeout: Duration,
    max_response_bytes: usize,
    http: Client,
}

impl N8nExecutor {
    pub fn new(
        bearer_token: Option<String>,
        hmac_secret: Option<String>,
        timeout_secs: u64,
        max_response_bytes: usize,
    ) -> Self {
        let http = Client::builder()
            .user_agent("glpi-hive/0.1")
            .build()
            .expect("build reqwest client");
        Self {
            bearer_token,
            hmac_secret,
            timeout: Duration::from_secs(timeout_secs.max(1)),
            max_response_bytes: max_response_bytes.max(1024),
            http,
        }
    }

    /// Execute an already-authorized n8n [`ToolSpec`].
    pub async fn execute_spec(
        &self,
        spec: &ToolSpec,
        arguments: &Value,
    ) -> Result<Value, ToolError> {
        if !matches!(
            spec.transport,
            ToolTransport::N8nWebhook | ToolTransport::N8nMcp
        ) {
            return Err(ToolError::NotAllowed(format!(
                "N8nExecutor only accepts n8n tools (got '{}')",
                spec.name
            )));
        }

        let body_bytes = serde_json::to_vec(arguments)
            .map_err(|e| ToolError::Execution(format!("failed to encode n8n payload: {e}")))?;

        let mut req = self
            .http
            .post(&spec.endpoint)
            .timeout(self.timeout)
            .header("Content-Type", "application/json");

        if let Some(token) = self.bearer_token.as_deref().filter(|t| !t.is_empty()) {
            req = req.bearer_auth(token);
        }
        if let Some(secret) = self.hmac_secret.as_deref().filter(|s| !s.is_empty()) {
            let sig = hmac_sha256_hex(secret.as_bytes(), &body_bytes);
            req = req.header("X-Hive-Signature-256", format!("sha256={sig}"));
        }

        let resp = req
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| ToolError::Execution(format!("n8n HTTP error: {e}")))?;

        read_bounded_json(resp, self.max_response_bytes).await
    }
}

/// Dispatch an allowlisted tool through [`ToolRegistry::authorize`] first, then invoke the
/// appropriate live HTTP executor (`DynatraceExecutor` or `N8nExecutor`).
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_live_tool(
    registry: &mut ToolRegistry,
    dynatrace: Option<&DynatraceExecutor>,
    n8n: Option<&N8nExecutor>,
    tool_name: &str,
    arguments: &Value,
    scope: &AccessScope,
    ticket_id: i64,
    caller_profiles: &HashSet<String>,
    approval: Option<&ApprovalToken>,
) -> Result<ToolExecutionResult, ToolError> {
    match registry.authorize(
        tool_name,
        arguments,
        scope,
        ticket_id,
        caller_profiles,
        approval,
    )? {
        AuthorizationOutcome::PendingApproval { audit } => Ok(ToolExecutionResult {
            status: ToolExecutionStatus::PendingApproval,
            audit,
            output: None,
        }),
        AuthorizationOutcome::Authorized {
            spec,
            arguments_hash,
            approval_id,
        } => {
            let output = match spec.transport {
                ToolTransport::DynatraceApiV2 | ToolTransport::DynatraceGrailDql => {
                    let exec = dynatrace.ok_or_else(|| {
                        ToolError::Execution("Dynatrace executor is not configured".to_owned())
                    })?;
                    exec.execute_spec(&spec, arguments).await?
                }
                ToolTransport::N8nWebhook | ToolTransport::N8nMcp => {
                    let exec = n8n.ok_or_else(|| {
                        ToolError::Execution("n8n executor is not configured".to_owned())
                    })?;
                    exec.execute_spec(&spec, arguments).await?
                }
            };
            let audit = registry.record_executed(
                ticket_id,
                scope.user_id,
                &spec,
                arguments_hash,
                approval_id,
            );
            Ok(ToolExecutionResult {
                status: ToolExecutionStatus::Executed,
                audit,
                output: Some(output),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::tools::{
        build_dynatrace_readonly_tools, build_n8n_workflow_tool, canonical_arguments_hash,
    };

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
    async fn dynatrace_executor_queries_mock_api_v2_and_grail_dql() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.to_ascii_lowercase()
                        .contains("authorization: api-token dt0c01.mock")
                );

                let body = if req.starts_with("GET /api/v2/problems") {
                    r#"{"totalCount":1,"problems":[{"problemId":"P-100","title":"High CPU"}]}"#
                } else if req.starts_with("POST /platform/storage/query/v1/query:execute") {
                    r#"{"state":"SUCCEEDED","records":[{"status":"ERROR","msg":"502 Bad Gateway"}]}"#
                } else {
                    r#"{"error":"unexpected"}"#
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.expect("write");
                sock.shutdown().await.expect("shutdown");
            }
        });

        let mut registry = ToolRegistry::new();
        for spec in build_dynatrace_readonly_tools(HashSet::from([1]), HashSet::new()) {
            registry.register_spec(spec);
        }
        let dt = DynatraceExecutor::new(
            format!("http://{addr}"),
            Some("dt0c01.mock".to_owned()),
            5,
            DEFAULT_MAX_RESPONSE_BYTES,
        );

        let r1 = dispatch_live_tool(
            &mut registry,
            Some(&dt),
            None,
            "dynatrace_list_problems",
            &json!({"from": "now-1h"}),
            &tech_scope(),
            42,
            &HashSet::new(),
            None,
        )
        .await
        .expect("problems ok");
        assert_eq!(r1.status, ToolExecutionStatus::Executed);
        assert_eq!(r1.output.unwrap()["totalCount"], 1);

        let r2 = dispatch_live_tool(
            &mut registry,
            Some(&dt),
            None,
            "dynatrace_grail_dql",
            &json!({"query": "fetch logs | filter status == \"ERROR\""}),
            &tech_scope(),
            42,
            &HashSet::new(),
            None,
        )
        .await
        .expect("dql ok");
        assert_eq!(r2.status, ToolExecutionStatus::Executed);
        assert_eq!(r2.output.unwrap()["state"], "SUCCEEDED");

        server.await.expect("server");
    }

    #[tokio::test]
    async fn n8n_action_blocks_without_hitl_and_signs_webhook_when_approved() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            let lower = req.to_ascii_lowercase();
            assert!(lower.contains("authorization: bearer n8n-secret-bearer"));
            assert!(lower.contains("x-hive-signature-256: sha256="));

            let body = r#"{"ok":true,"action":"restarted"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.expect("write");
            sock.shutdown().await.expect("shutdown");
        });

        let mut registry = ToolRegistry::new();
        let spec = build_n8n_workflow_tool(
            "n8n_restart_nginx",
            "Restart nginx via n8n webhook",
            format!("http://{addr}/webhook/restart"),
            ToolRisk::Action,
            json!({
                "type": "object",
                "properties": { "host": { "type": "string" } },
                "required": ["host"],
                "additionalProperties": false
            }),
            HashSet::from([1]),
            HashSet::from(["Technician".to_owned()]),
            false,
        )
        .expect("spec");
        registry.register_spec(spec);

        let n8n = N8nExecutor::new(
            Some("n8n-secret-bearer".to_owned()),
            Some("hmac-key".to_owned()),
            5,
            DEFAULT_MAX_RESPONSE_BYTES,
        );
        let profiles = HashSet::from(["Technician".to_owned()]);
        let args = json!({"host": "web-01"});

        // 1. Without approval -> pending_approval (no HTTP request made)
        let pending = dispatch_live_tool(
            &mut registry,
            None,
            Some(&n8n),
            "n8n_restart_nginx",
            &args,
            &tech_scope(),
            99,
            &profiles,
            None,
        )
        .await
        .expect("pending");
        assert_eq!(pending.status, ToolExecutionStatus::PendingApproval);

        // 2. With valid bound ApprovalToken -> executes HTTP webhook
        let token = ApprovalToken {
            approval_id: "appr-99".to_owned(),
            approved_by_user_id: 7,
            ticket_id: 99,
            tool_name: "n8n_restart_nginx".to_owned(),
            arguments_hash: canonical_arguments_hash(&args),
        };
        let done = dispatch_live_tool(
            &mut registry,
            None,
            Some(&n8n),
            "n8n_restart_nginx",
            &args,
            &tech_scope(),
            99,
            &profiles,
            Some(&token),
        )
        .await
        .expect("executed");
        assert_eq!(done.status, ToolExecutionStatus::Executed);
        assert_eq!(done.output.unwrap()["action"], "restarted");

        server.await.expect("server");
    }
}
