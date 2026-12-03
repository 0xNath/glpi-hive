//! Allowlisted, approval-gated OpenAI tool-calling / MCP-ready layer for `glpi-hive`.
//!
//! Supports:
//! - **n8n** workflows (webhook or MCP trigger) registered in an explicit allowlist with
//!   JSON parameter schema, GLPI entity/profile scope, and risk level (`read_only` vs
//!   `action`). `action` tools ALWAYS require an explicit Human-in-the-Loop (HITL)
//!   [`ApprovalToken`] minted by GLPI and bound to `(ticket_id, tool_name, sha256(canonical_args))`.
//! - **Dynatrace** strictly `read_only` observability tools (API v2 `/problems`, `/entities`,
//!   `/metrics/query` and Grail DQL logs/traces) using a scoped read-only API token.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::acl::AccessScope;

/// Risk classification for operational tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRisk {
    ReadOnly,
    Action,
}

/// Transport protocol for an allowlisted tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolTransport {
    N8nWebhook,
    N8nMcp,
    DynatraceApiV2,
    DynatraceGrailDql,
}

impl ToolTransport {
    pub fn is_dynatrace(self) -> bool {
        matches!(self, Self::DynatraceApiV2 | Self::DynatraceGrailDql)
    }
}

/// Errors returned by tool registration and invocation.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid tool specification: {0}")]
    InvalidSpec(String),
    #[error("tool not allowed: {0}")]
    NotAllowed(String),
    #[error("tool argument validation failed: {0}")]
    Validation(String),
    #[error("tool execution failed: {0}")]
    Execution(String),
}

/// Canonicalize a JSON value by recursively sorting all object keys so that
/// [`canonical_arguments_hash`] produces a deterministic SHA-256 digest.
fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Deterministic SHA-256 hex digest of canonicalized tool arguments for HITL binding.
pub fn canonical_arguments_hash(arguments: &Value) -> String {
    let canonical = canonicalize_value(arguments);
    let encoded = serde_json::to_string(&canonical).unwrap_or_default();
    let digest = Sha256::digest(encoded.as_bytes());
    hex::encode(digest)
}

/// Allowlisted tool definition compatible with OpenAI tool-calling and MCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub transport: ToolTransport,
    pub risk: ToolRisk,
    pub endpoint: String,
    pub parameters_schema: Value,
    pub allowed_entities: HashSet<i64>,
    pub allowed_profiles: HashSet<String>,
}

impl ToolSpec {
    /// Construct a validated [`ToolSpec`].
    ///
    /// Enforces:
    /// - Non-empty tool name.
    /// - Dynatrace tools MUST be [`ToolRisk::ReadOnly`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        transport: ToolTransport,
        risk: ToolRisk,
        endpoint: impl Into<String>,
        parameters_schema: Value,
        allowed_entities: HashSet<i64>,
        allowed_profiles: HashSet<String>,
    ) -> Result<Self, ToolError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(ToolError::InvalidSpec(
                "tool name must not be empty".to_owned(),
            ));
        }
        if transport.is_dynatrace() && risk != ToolRisk::ReadOnly {
            return Err(ToolError::InvalidSpec(format!(
                "Dynatrace tool '{name}' must be read_only (got {risk:?})"
            )));
        }
        Ok(Self {
            name,
            description: description.into(),
            transport,
            risk,
            endpoint: endpoint.into(),
            parameters_schema,
            allowed_entities,
            allowed_profiles,
        })
    }

    /// Export as an OpenAI-compatible function tool definition.
    pub fn to_openai_tool(&self) -> Value {
        json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema,
            }
        })
    }
}

/// Explicit Human-in-the-Loop approval minted by GLPI for an `action` tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub approval_id: String,
    pub approved_by_user_id: i64,
    pub ticket_id: i64,
    pub tool_name: String,
    pub arguments_hash: String,
}

/// Outcome recorded in an [`AuditRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Executed,
    PendingApproval,
    Denied,
}

/// Audit trail entry intended to be logged on the originating GLPI ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ticket_id: i64,
    pub user_id: i64,
    pub tool_name: String,
    pub risk: ToolRisk,
    pub status: AuditStatus,
    pub arguments_hash: String,
    pub approval_id: Option<String>,
    pub reason: String,
}

/// Outcome status of a gated tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolExecutionStatus {
    Executed,
    PendingApproval,
}

/// Result of [`ToolRegistry::authorize`] before running an external executor.
#[derive(Debug, Clone)]
pub enum AuthorizationOutcome {
    Authorized {
        spec: ToolSpec,
        arguments_hash: String,
        approval_id: Option<String>,
    },
    PendingApproval {
        audit: AuditRecord,
    },
}

/// Result of calling [`ToolRegistry::invoke`].
#[derive(Debug, Clone)]
pub struct ToolExecutionResult {
    pub status: ToolExecutionStatus,
    pub audit: AuditRecord,
    pub output: Option<Value>,
}

/// Backend executor for an allowlisted tool.
pub trait ToolExecutor: Send + Sync {
    fn execute(&self, spec: &ToolSpec, arguments: &Value) -> Result<Value, ToolError>;
}

impl<F> ToolExecutor for F
where
    F: Fn(&ToolSpec, &Value) -> Result<Value, ToolError> + Send + Sync,
{
    fn execute(&self, spec: &ToolSpec, arguments: &Value) -> Result<Value, ToolError> {
        self(spec, arguments)
    }
}

/// Strict allowlist registry with GLPI scope checks, JSON schema validation,
/// HITL approval gating, and ticket audit logging.
#[derive(Default)]
pub struct ToolRegistry {
    specs: HashMap<String, ToolSpec>,
    executors: HashMap<String, Box<dyn ToolExecutor>>,
    audit_log: Vec<AuditRecord>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<E: ToolExecutor + 'static>(&mut self, spec: ToolSpec, executor: E) {
        let name = spec.name.clone();
        self.specs.insert(name.clone(), spec);
        self.executors.insert(name, Box::new(executor));
    }

    pub fn audit_log(&self) -> &[AuditRecord] {
        &self.audit_log
    }

    /// Return only the OpenAI tool definitions authorized for the caller.
    pub fn list_openai_tools(
        &self,
        scope: &AccessScope,
        caller_profiles: &HashSet<String>,
    ) -> Vec<Value> {
        let mut names: Vec<&String> = self.specs.keys().collect();
        names.sort();
        names
            .into_iter()
            .filter_map(|name| {
                let spec = &self.specs[name];
                if Self::is_caller_authorized(spec, scope, caller_profiles) {
                    Some(spec.to_openai_tool())
                } else {
                    None
                }
            })
            .collect()
    }

    fn is_caller_authorized(
        spec: &ToolSpec,
        scope: &AccessScope,
        caller_profiles: &HashSet<String>,
    ) -> bool {
        if !scope.is_technician {
            return false;
        }
        if !spec.allowed_entities.is_empty() && spec.allowed_entities.is_disjoint(&scope.entities) {
            return false;
        }
        if !spec.allowed_profiles.is_empty() && spec.allowed_profiles.is_disjoint(caller_profiles) {
            return false;
        }
        true
    }

    fn validate_arguments(spec: &ToolSpec, arguments: &Value) -> Result<(), ToolError> {
        let Some(arg_map) = arguments.as_object() else {
            return Err(ToolError::Validation(format!(
                "arguments for '{}' must be a JSON object",
                spec.name
            )));
        };

        let schema = &spec.parameters_schema;

        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(key) = req.as_str()
                    && !arg_map.contains_key(key)
                {
                    return Err(ToolError::Validation(format!(
                        "missing required parameter '{key}' for '{}'",
                        spec.name
                    )));
                }
            }
        }

        let properties = schema.get("properties").and_then(Value::as_object);
        let disallow_additional =
            schema.get("additionalProperties").and_then(Value::as_bool) == Some(false);

        if disallow_additional {
            let mut extra: Vec<&str> = arg_map
                .keys()
                .filter(|k| properties.is_none_or(|p| !p.contains_key(*k)))
                .map(String::as_str)
                .collect();
            if !extra.is_empty() {
                extra.sort_unstable();
                return Err(ToolError::Validation(format!(
                    "unexpected parameters {extra:?} for '{}'",
                    spec.name
                )));
            }
        }

        // Validate primitive property types when declared in the schema.
        if let Some(props) = properties {
            for (key, val) in arg_map {
                if let Some(expected_type) = props
                    .get(key)
                    .and_then(|p| p.get("type"))
                    .and_then(Value::as_str)
                {
                    let matches = match expected_type {
                        "string" => val.is_string(),
                        "integer" => val.is_i64() || val.is_u64(),
                        "number" => val.is_number(),
                        "boolean" => val.is_boolean(),
                        "array" => val.is_array(),
                        "object" => val.is_object(),
                        _ => true,
                    };
                    if !matches {
                        return Err(ToolError::Validation(format!(
                            "parameter '{key}' for '{}' expected type '{expected_type}'",
                            spec.name
                        )));
                    }
                }
            }
        }

        Ok(())
    }

    /// Authorize an allowlisted tool call (allowlist + GLPI scope + JSON schema + HITL token)
    /// without executing it yet. External async executors MUST call this before dispatching HTTP.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        scope: &AccessScope,
        ticket_id: i64,
        caller_profiles: &HashSet<String>,
        approval: Option<&ApprovalToken>,
    ) -> Result<AuthorizationOutcome, ToolError> {
        let args_hash = canonical_arguments_hash(arguments);

        let Some(spec) = self.specs.get(tool_name).cloned() else {
            self.audit_log.push(AuditRecord {
                ticket_id,
                user_id: scope.user_id,
                tool_name: tool_name.to_owned(),
                risk: ToolRisk::Action,
                status: AuditStatus::Denied,
                arguments_hash: args_hash,
                approval_id: None,
                reason: "tool not in allowlist".to_owned(),
            });
            return Err(ToolError::NotAllowed(format!(
                "tool '{tool_name}' is not in the allowlist"
            )));
        };

        if !Self::is_caller_authorized(&spec, scope, caller_profiles) {
            self.audit_log.push(AuditRecord {
                ticket_id,
                user_id: scope.user_id,
                tool_name: spec.name.clone(),
                risk: spec.risk,
                status: AuditStatus::Denied,
                arguments_hash: args_hash,
                approval_id: None,
                reason: "caller lacks entity/profile scope".to_owned(),
            });
            return Err(ToolError::NotAllowed(format!(
                "caller user_id={} is not authorized to invoke '{}'",
                scope.user_id, spec.name
            )));
        }

        Self::validate_arguments(&spec, arguments)?;

        if spec.risk == ToolRisk::Action {
            let valid_approval = approval.is_some_and(|tok| {
                tok.tool_name == spec.name
                    && tok.ticket_id == ticket_id
                    && tok.arguments_hash == args_hash
                    && tok.approved_by_user_id > 0
            });
            if !valid_approval {
                let audit = AuditRecord {
                    ticket_id,
                    user_id: scope.user_id,
                    tool_name: spec.name.clone(),
                    risk: spec.risk,
                    status: AuditStatus::PendingApproval,
                    arguments_hash: args_hash,
                    approval_id: None,
                    reason: "explicit GLPI human-in-the-loop approval required".to_owned(),
                };
                self.audit_log.push(audit.clone());
                return Ok(AuthorizationOutcome::PendingApproval { audit });
            }
        }

        Ok(AuthorizationOutcome::Authorized {
            spec,
            arguments_hash: args_hash,
            approval_id: approval.map(|a| a.approval_id.clone()),
        })
    }

    /// Record an executed audit entry after an async external executor succeeds.
    pub fn record_executed(
        &mut self,
        ticket_id: i64,
        user_id: i64,
        spec: &ToolSpec,
        arguments_hash: String,
        approval_id: Option<String>,
    ) -> AuditRecord {
        let audit = AuditRecord {
            ticket_id,
            user_id,
            tool_name: spec.name.clone(),
            risk: spec.risk,
            status: AuditStatus::Executed,
            arguments_hash,
            approval_id,
            reason: String::new(),
        };
        self.audit_log.push(audit.clone());
        audit
    }

    /// Register a tool specification without an in-process sync executor (for async HTTP executors).
    pub fn register_spec(&mut self, spec: ToolSpec) {
        self.specs.insert(spec.name.clone(), spec);
    }

    /// Invoke an allowlisted tool with GLPI scope, JSON schema, and HITL approval enforcement.
    #[allow(clippy::too_many_arguments)]
    pub fn invoke(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        scope: &AccessScope,
        ticket_id: i64,
        caller_profiles: &HashSet<String>,
        approval: Option<&ApprovalToken>,
    ) -> Result<ToolExecutionResult, ToolError> {
        match self.authorize(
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
                let executor = self.executors.get(&spec.name).ok_or_else(|| {
                    ToolError::Execution(format!(
                        "no in-process executor registered for '{}'",
                        spec.name
                    ))
                })?;
                let output = executor.execute(&spec, arguments)?;
                let audit = self.record_executed(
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
}

/// Create an allowlisted n8n workflow [`ToolSpec`] (webhook or MCP trigger).
#[allow(clippy::too_many_arguments)]
pub fn build_n8n_workflow_tool(
    name: impl Into<String>,
    description: impl Into<String>,
    endpoint: impl Into<String>,
    risk: ToolRisk,
    parameters_schema: Value,
    allowed_entities: HashSet<i64>,
    allowed_profiles: HashSet<String>,
    use_mcp: bool,
) -> Result<ToolSpec, ToolError> {
    ToolSpec::new(
        name,
        description,
        if use_mcp {
            ToolTransport::N8nMcp
        } else {
            ToolTransport::N8nWebhook
        },
        risk,
        endpoint,
        parameters_schema,
        allowed_entities,
        allowed_profiles,
    )
}

/// Build the standard read-only Dynatrace API v2 & Grail DQL tool definitions.
pub fn build_dynatrace_readonly_tools(
    allowed_entities: HashSet<i64>,
    allowed_profiles: HashSet<String>,
) -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "dynatrace_list_problems",
            "Query active or recent Dynatrace problems (API v2 /problems).",
            ToolTransport::DynatraceApiV2,
            ToolRisk::ReadOnly,
            "/api/v2/problems",
            json!({
                "type": "object",
                "properties": {
                    "from": { "type": "string", "description": "Start timeframe, e.g. now-2h" },
                    "problemSelector": { "type": "string" }
                },
                "additionalProperties": false
            }),
            allowed_entities.clone(),
            allowed_profiles.clone(),
        )
        .expect("valid dynatrace_list_problems spec"),
        ToolSpec::new(
            "dynatrace_list_entities",
            "Query monitored Dynatrace entities (API v2 /entities).",
            ToolTransport::DynatraceApiV2,
            ToolRisk::ReadOnly,
            "/api/v2/entities",
            json!({
                "type": "object",
                "properties": {
                    "entitySelector": { "type": "string" },
                    "from": { "type": "string" }
                },
                "required": ["entitySelector"],
                "additionalProperties": false
            }),
            allowed_entities.clone(),
            allowed_profiles.clone(),
        )
        .expect("valid dynatrace_list_entities spec"),
        ToolSpec::new(
            "dynatrace_query_metrics",
            "Query Dynatrace metrics (API v2 /metrics/query).",
            ToolTransport::DynatraceApiV2,
            ToolRisk::ReadOnly,
            "/api/v2/metrics/query",
            json!({
                "type": "object",
                "properties": {
                    "metricSelector": { "type": "string" },
                    "entitySelector": { "type": "string" },
                    "from": { "type": "string" }
                },
                "required": ["metricSelector"],
                "additionalProperties": false
            }),
            allowed_entities.clone(),
            allowed_profiles.clone(),
        )
        .expect("valid dynatrace_query_metrics spec"),
        ToolSpec::new(
            "dynatrace_grail_dql",
            "Run a read-only Grail DQL query over logs or traces.",
            ToolTransport::DynatraceGrailDql,
            ToolRisk::ReadOnly,
            "/platform/storage/query/v1/query:execute",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Read-only DQL query" },
                    "defaultTimeframeStart": { "type": "string" }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            allowed_entities,
            allowed_profiles,
        )
        .expect("valid dynatrace_grail_dql spec"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tech_scope() -> AccessScope {
        AccessScope {
            user_id: 7,
            entities: HashSet::from([1]),
            groups: HashSet::from([10]),
            can_see_private: true,
            is_technician: true,
        }
    }

    #[test]
    fn dynatrace_action_risk_is_rejected() {
        let err = ToolSpec::new(
            "dt_mutate",
            "Forbidden mutation",
            ToolTransport::DynatraceApiV2,
            ToolRisk::Action,
            "/api/v2/settings",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            HashSet::new(),
            HashSet::new(),
        )
        .unwrap_err();
        assert!(matches!(err, ToolError::InvalidSpec(_)));
    }

    #[test]
    fn n8n_action_requires_bound_hitl_approval_token() {
        let mut registry = ToolRegistry::new();
        let spec = build_n8n_workflow_tool(
            "n8n_restart_service",
            "Restart a service via n8n",
            "https://n8n.internal/webhook/restart",
            ToolRisk::Action,
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "service": { "type": "string" }
                },
                "required": ["host", "service"],
                "additionalProperties": false
            }),
            HashSet::from([1]),
            HashSet::from(["Super-Admin".to_owned(), "Technician".to_owned()]),
            false,
        )
        .expect("valid n8n spec");

        registry.register(spec, |_spec: &ToolSpec, args: &Value| {
            Ok(json!({"restarted": args["service"]}))
        });

        let profiles = HashSet::from(["Technician".to_owned()]);
        let args = json!({"service": "nginx", "host": "web-01"});

        // 1. Without approval -> pending_approval
        let pending = registry
            .invoke(
                "n8n_restart_service",
                &args,
                &tech_scope(),
                500,
                &profiles,
                None,
            )
            .expect("pending result");
        assert_eq!(pending.status, ToolExecutionStatus::PendingApproval);
        assert!(pending.output.is_none());

        // 2. With approval bound to different arguments -> still pending_approval
        let wrong_args_token = ApprovalToken {
            approval_id: "appr-1".to_owned(),
            approved_by_user_id: 7,
            ticket_id: 500,
            tool_name: "n8n_restart_service".to_owned(),
            arguments_hash: canonical_arguments_hash(
                &json!({"host": "db-01", "service": "postgres"}),
            ),
        };
        let still_pending = registry
            .invoke(
                "n8n_restart_service",
                &args,
                &tech_scope(),
                500,
                &profiles,
                Some(&wrong_args_token),
            )
            .expect("mismatch stays pending");
        assert_eq!(still_pending.status, ToolExecutionStatus::PendingApproval);

        // 3. With approval bound to exact canonical hash (key order independent) -> executed
        let valid_token = ApprovalToken {
            approval_id: "appr-2".to_owned(),
            approved_by_user_id: 7,
            ticket_id: 500,
            tool_name: "n8n_restart_service".to_owned(),
            arguments_hash: canonical_arguments_hash(
                &json!({"host": "web-01", "service": "nginx"}),
            ),
        };
        let executed = registry
            .invoke(
                "n8n_restart_service",
                &args,
                &tech_scope(),
                500,
                &profiles,
                Some(&valid_token),
            )
            .expect("executed result");
        assert_eq!(executed.status, ToolExecutionStatus::Executed);
        assert_eq!(executed.output, Some(json!({"restarted": "nginx"})));
        assert_eq!(executed.audit.approval_id.as_deref(), Some("appr-2"));
        assert_eq!(registry.audit_log().len(), 3);
    }

    #[test]
    fn rejects_unknown_tool_and_non_technician() {
        let mut registry = ToolRegistry::new();
        for dt in build_dynatrace_readonly_tools(HashSet::from([1]), HashSet::new()) {
            registry.register(dt, |_spec: &ToolSpec, _args: &Value| {
                Ok(json!({"problems": []}))
            });
        }

        let err = registry
            .invoke(
                "not_registered",
                &json!({}),
                &tech_scope(),
                10,
                &HashSet::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(err, ToolError::NotAllowed(_)));

        let requester = AccessScope {
            user_id: 99,
            entities: HashSet::from([1]),
            groups: HashSet::new(),
            can_see_private: false,
            is_technician: false,
        };
        assert!(
            registry
                .list_openai_tools(&requester, &HashSet::new())
                .is_empty()
        );
        let err = registry
            .invoke(
                "dynatrace_list_problems",
                &json!({"from": "now-1h"}),
                &requester,
                10,
                &HashSet::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(err, ToolError::NotAllowed(_)));
    }

    #[test]
    fn validates_required_and_additional_properties() {
        let mut registry = ToolRegistry::new();
        for dt in build_dynatrace_readonly_tools(HashSet::from([1]), HashSet::new()) {
            registry.register(dt, |_spec: &ToolSpec, _args: &Value| {
                Ok(json!({"records": []}))
            });
        }

        let missing = registry
            .invoke(
                "dynatrace_grail_dql",
                &json!({}),
                &tech_scope(),
                12,
                &HashSet::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(missing, ToolError::Validation(_)));

        let extra = registry
            .invoke(
                "dynatrace_grail_dql",
                &json!({"query": "fetch logs", "injected": true}),
                &tech_scope(),
                12,
                &HashSet::new(),
                None,
            )
            .unwrap_err();
        assert!(matches!(extra, ToolError::Validation(_)));
    }
}
