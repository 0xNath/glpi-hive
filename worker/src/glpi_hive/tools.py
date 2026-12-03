"""Allowlisted, approval-gated tool-calling / MCP-ready layer for glpi-hive.

Supports:
- **n8n** workflows (webhook or MCP trigger) registered in an explicit allowlist with
  JSON parameter schema, GLPI entity/profile scope, and risk level (`read_only` vs
  `action`). `action` tools ALWAYS require explicit Human-in-the-Loop (HITL) approval
  in GLPI before execution, and every call produces a ticket audit record.
- **Dynatrace** read-only observability tools (API v2 `/problems`, `/entities`,
  `/metrics/query` and Grail DQL logs/traces) using a scoped read-only API token.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from .acl import AccessScope

ToolRisk = Literal["read_only", "action"]
ToolTransport = Literal[
    "n8n_webhook",
    "n8n_mcp",
    "dynatrace_api_v2",
    "dynatrace_grail_dql",
]
DYNATRACE_TRANSPORTS: frozenset[str] = frozenset({"dynatrace_api_v2", "dynatrace_grail_dql"})


class ToolError(RuntimeError):
    """Base error for tool registration and invocation."""


class ToolNotAllowedError(ToolError):
    """Raised when a tool is not in the allowlist or caller lacks scope."""


class ToolValidationError(ToolError):
    """Raised when tool arguments violate the declared JSON parameter schema."""


def canonical_arguments_hash(arguments: dict[str, Any]) -> str:
    """Deterministic SHA-256 hash of canonicalized tool arguments for HITL binding."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolSpec:
    """Allowlisted tool definition compatible with OpenAI tool-calling and MCP."""

    name: str
    description: str
    transport: ToolTransport
    risk: ToolRisk
    endpoint: str
    parameters_schema: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}, "additionalProperties": False}
    )
    allowed_entities: frozenset[int] = field(default_factory=frozenset)
    allowed_profiles: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("Tool name must not be empty")
        if self.transport in DYNATRACE_TRANSPORTS and self.risk != "read_only":
            raise ValueError(
                f"Dynatrace tool {self.name!r} must be read_only (got risk={self.risk!r})"
            )

    def to_openai_tool(self) -> dict[str, Any]:
        """Export as an OpenAI-compatible function tool definition."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters_schema,
            },
        }


@dataclass(frozen=True)
class ApprovalToken:
    """Explicit Human-in-the-Loop approval minted by GLPI for an `action` tool call."""

    approval_id: str
    approved_by_user_id: int
    ticket_id: int
    tool_name: str
    arguments_hash: str


@dataclass(frozen=True)
class AuditRecord:
    """Audit trail entry intended to be logged on the originating GLPI ticket."""

    ticket_id: int
    user_id: int
    tool_name: str
    risk: ToolRisk
    status: Literal["executed", "pending_approval", "denied"]
    arguments_hash: str
    approval_id: str | None = None
    reason: str = ""


@dataclass(frozen=True)
class ToolExecutionResult:
    """Outcome of a gated tool invocation."""

    status: Literal["executed", "pending_approval"]
    audit: AuditRecord
    output: Any = None


ToolExecutor = Callable[[ToolSpec, dict[str, Any]], Any]


class ToolRegistry:
    """Strict allowlist registry with GLPI scope checks, HITL gating, and audit logging."""

    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self._executors: dict[str, ToolExecutor] = {}
        self.audit_log: list[AuditRecord] = []

    def register(self, spec: ToolSpec, executor: ToolExecutor) -> None:
        self._specs[spec.name] = spec
        self._executors[spec.name] = executor

    def list_openai_tools(
        self,
        scope: AccessScope,
        *,
        caller_profiles: frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]]:
        """Return only the OpenAI tool definitions authorized for the caller."""
        tools: list[dict[str, Any]] = []
        for spec in self._specs.values():
            if self._is_caller_authorized(spec, scope, caller_profiles):
                tools.append(spec.to_openai_tool())
        return tools

    @staticmethod
    def _is_caller_authorized(
        spec: ToolSpec,
        scope: AccessScope,
        caller_profiles: frozenset[str],
    ) -> bool:
        if not scope.is_technician:
            return False
        if spec.allowed_entities and not (spec.allowed_entities & scope.entities):
            return False
        if spec.allowed_profiles and not (spec.allowed_profiles & caller_profiles):
            return False
        return True

    @staticmethod
    def _validate_arguments(spec: ToolSpec, arguments: dict[str, Any]) -> None:
        schema = spec.parameters_schema
        required = schema.get("required", [])
        for key in required:
            if key not in arguments:
                raise ToolValidationError(f"Missing required parameter {key!r} for {spec.name!r}")

        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(arguments.keys()) - set(properties.keys())
            if extra:
                raise ToolValidationError(
                    f"Unexpected parameters {sorted(extra)} for {spec.name!r}"
                )

    def invoke(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        scope: AccessScope,
        ticket_id: int,
        caller_profiles: frozenset[str] = frozenset(),
        approval: ApprovalToken | None = None,
    ) -> ToolExecutionResult:
        """Invoke an allowlisted tool with scope, schema, and HITL approval enforcement."""
        args_hash = canonical_arguments_hash(arguments)
        spec = self._specs.get(tool_name)
        if spec is None:
            self.audit_log.append(
                AuditRecord(
                    ticket_id=ticket_id,
                    user_id=scope.user_id,
                    tool_name=tool_name,
                    risk="action",
                    status="denied",
                    arguments_hash=args_hash,
                    reason="tool not in allowlist",
                )
            )
            raise ToolNotAllowedError(f"Tool {tool_name!r} is not in the allowlist")

        if not self._is_caller_authorized(spec, scope, caller_profiles):
            self.audit_log.append(
                AuditRecord(
                    ticket_id=ticket_id,
                    user_id=scope.user_id,
                    tool_name=spec.name,
                    risk=spec.risk,
                    status="denied",
                    arguments_hash=args_hash,
                    reason="caller lacks entity/profile scope",
                )
            )
            raise ToolNotAllowedError(
                f"Caller user_id={scope.user_id} is not authorized to invoke {spec.name!r}"
            )

        self._validate_arguments(spec, arguments)

        if spec.risk == "action":
            valid_approval = (
                approval is not None
                and approval.tool_name == spec.name
                and approval.ticket_id == ticket_id
                and approval.arguments_hash == args_hash
                and approval.approved_by_user_id > 0
            )
            if not valid_approval:
                audit = AuditRecord(
                    ticket_id=ticket_id,
                    user_id=scope.user_id,
                    tool_name=spec.name,
                    risk=spec.risk,
                    status="pending_approval",
                    arguments_hash=args_hash,
                    reason="explicit GLPI human-in-the-loop approval required",
                )
                self.audit_log.append(audit)
                return ToolExecutionResult(status="pending_approval", audit=audit, output=None)

        output = self._executors[spec.name](spec, arguments)
        audit = AuditRecord(
            ticket_id=ticket_id,
            user_id=scope.user_id,
            tool_name=spec.name,
            risk=spec.risk,
            status="executed",
            arguments_hash=args_hash,
            approval_id=approval.approval_id if approval is not None else None,
        )
        self.audit_log.append(audit)
        return ToolExecutionResult(status="executed", audit=audit, output=output)


def build_n8n_workflow_tool(
    *,
    name: str,
    description: str,
    endpoint: str,
    risk: ToolRisk,
    parameters_schema: dict[str, Any],
    allowed_entities: frozenset[int] = frozenset(),
    allowed_profiles: frozenset[str] = frozenset(),
    use_mcp: bool = False,
) -> ToolSpec:
    """Create an allowlisted n8n workflow ToolSpec (webhook or MCP trigger)."""
    return ToolSpec(
        name=name,
        description=description,
        transport="n8n_mcp" if use_mcp else "n8n_webhook",
        risk=risk,
        endpoint=endpoint,
        parameters_schema=parameters_schema,
        allowed_entities=allowed_entities,
        allowed_profiles=allowed_profiles,
    )


def build_dynatrace_readonly_tools(
    *,
    allowed_entities: frozenset[int] = frozenset(),
    allowed_profiles: frozenset[str] = frozenset(),
) -> list[ToolSpec]:
    """Return standard read-only Dynatrace API v2 & Grail DQL tool definitions."""
    return [
        ToolSpec(
            name="dynatrace_list_problems",
            description="Query active or recent Dynatrace problems (API v2 /problems).",
            transport="dynatrace_api_v2",
            risk="read_only",
            endpoint="/api/v2/problems",
            parameters_schema={
                "type": "object",
                "properties": {
                    "from": {"type": "string", "description": "Start timeframe, e.g. now-2h"},
                    "problemSelector": {"type": "string"},
                },
                "additionalProperties": False,
            },
            allowed_entities=allowed_entities,
            allowed_profiles=allowed_profiles,
        ),
        ToolSpec(
            name="dynatrace_list_entities",
            description="Query monitored Dynatrace entities (API v2 /entities).",
            transport="dynatrace_api_v2",
            risk="read_only",
            endpoint="/api/v2/entities",
            parameters_schema={
                "type": "object",
                "properties": {
                    "entitySelector": {"type": "string"},
                    "from": {"type": "string"},
                },
                "required": ["entitySelector"],
                "additionalProperties": False,
            },
            allowed_entities=allowed_entities,
            allowed_profiles=allowed_profiles,
        ),
        ToolSpec(
            name="dynatrace_query_metrics",
            description="Query Dynatrace metrics (API v2 /metrics/query).",
            transport="dynatrace_api_v2",
            risk="read_only",
            endpoint="/api/v2/metrics/query",
            parameters_schema={
                "type": "object",
                "properties": {
                    "metricSelector": {"type": "string"},
                    "entitySelector": {"type": "string"},
                    "from": {"type": "string"},
                },
                "required": ["metricSelector"],
                "additionalProperties": False,
            },
            allowed_entities=allowed_entities,
            allowed_profiles=allowed_profiles,
        ),
        ToolSpec(
            name="dynatrace_grail_dql",
            description="Run a read-only Grail DQL query over logs or traces.",
            transport="dynatrace_grail_dql",
            risk="read_only",
            endpoint="/platform/storage/query/v1/query:execute",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Read-only DQL query"},
                    "defaultTimeframeStart": {"type": "string"},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
            allowed_entities=allowed_entities,
            allowed_profiles=allowed_profiles,
        ),
    ]
