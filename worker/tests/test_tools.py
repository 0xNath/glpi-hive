"""Unit tests for the allowlisted, approval-gated n8n & Dynatrace tools layer."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

WORKER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(WORKER_SRC) not in sys.path:
    sys.path.insert(0, str(WORKER_SRC))

from glpi_hive.acl import AccessScope  # noqa: E402
from glpi_hive.tools import (  # noqa: E402
    ApprovalToken,
    ToolNotAllowedError,
    ToolRegistry,
    ToolSpec,
    ToolValidationError,
    build_dynatrace_readonly_tools,
    build_n8n_workflow_tool,
    canonical_arguments_hash,
)


class TestToolRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = ToolRegistry()
        self.calls: list[tuple[str, dict]] = []

        def fake_executor(spec: ToolSpec, args: dict) -> dict:
            self.calls.append((spec.name, args))
            return {"ok": True, "tool": spec.name}

        for dt_spec in build_dynatrace_readonly_tools(allowed_entities=frozenset({1})):
            self.registry.register(dt_spec, fake_executor)

        self.n8n_diag = build_n8n_workflow_tool(
            name="n8n_check_vpn_status",
            description="Check VPN tunnel health (read-only diagnostic).",
            endpoint="/webhook/check-vpn",
            risk="read_only",
            parameters_schema={
                "type": "object",
                "properties": {"gateway": {"type": "string"}},
                "required": ["gateway"],
                "additionalProperties": False,
            },
            allowed_entities=frozenset({1}),
            allowed_profiles=frozenset({"Super-Admin", "Technician"}),
        )
        self.registry.register(self.n8n_diag, fake_executor)

        self.n8n_remediate = build_n8n_workflow_tool(
            name="n8n_restart_service",
            description="Restart a remote service via n8n remediation workflow.",
            endpoint="/webhook/restart-service",
            risk="action",
            parameters_schema={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "service": {"type": "string"},
                },
                "required": ["host", "service"],
                "additionalProperties": False,
            },
            allowed_entities=frozenset({1}),
            allowed_profiles=frozenset({"Super-Admin"}),
            use_mcp=True,
        )
        self.registry.register(self.n8n_remediate, fake_executor)

        self.tech_scope = AccessScope(
            user_id=42,
            entities=frozenset({1}),
            groups=frozenset({10}),
            can_see_private=True,
            is_technician=True,
        )

    def test_unknown_tool_is_rejected_and_audited(self) -> None:
        with self.assertRaises(ToolNotAllowedError):
            self.registry.invoke(
                tool_name="n8n_unlisted_delete_all",
                arguments={},
                scope=self.tech_scope,
                ticket_id=100,
                caller_profiles=frozenset({"Super-Admin"}),
            )
        self.assertEqual(len(self.calls), 0)
        self.assertEqual(self.registry.audit_log[-1].status, "denied")

    def test_dynatrace_cannot_be_registered_as_action(self) -> None:
        with self.assertRaises(ValueError):
            ToolSpec(
                name="dynatrace_bad",
                description="Invalid",
                transport="dynatrace_api_v2",
                risk="action",
                endpoint="/api/v2/problems",
            )

    def test_dynatrace_readonly_tool_executes_without_approval(self) -> None:
        result = self.registry.invoke(
            tool_name="dynatrace_list_problems",
            arguments={"from": "now-1h"},
            scope=self.tech_scope,
            ticket_id=101,
            caller_profiles=frozenset({"Technician"}),
        )
        self.assertEqual(result.status, "executed")
        self.assertEqual(result.audit.status, "executed")
        self.assertEqual(len(self.calls), 1)

    def test_n8n_action_requires_hitl_approval_before_execution(self) -> None:
        args = {"host": "app-01", "service": "nginx"}
        result = self.registry.invoke(
            tool_name="n8n_restart_service",
            arguments=args,
            scope=self.tech_scope,
            ticket_id=102,
            caller_profiles=frozenset({"Super-Admin"}),
        )
        self.assertEqual(result.status, "pending_approval")
        self.assertEqual(result.audit.status, "pending_approval")
        self.assertEqual(len(self.calls), 0)

    def test_n8n_action_executes_with_matching_approval_token(self) -> None:
        args = {"host": "app-01", "service": "nginx"}
        token = ApprovalToken(
            approval_id="appr-999",
            approved_by_user_id=42,
            ticket_id=102,
            tool_name="n8n_restart_service",
            arguments_hash=canonical_arguments_hash(args),
        )
        result = self.registry.invoke(
            tool_name="n8n_restart_service",
            arguments=args,
            scope=self.tech_scope,
            ticket_id=102,
            caller_profiles=frozenset({"Super-Admin"}),
            approval=token,
        )
        self.assertEqual(result.status, "executed")
        self.assertEqual(result.audit.approval_id, "appr-999")
        self.assertEqual(len(self.calls), 1)

    def test_mismatched_approval_arguments_hash_blocks_execution(self) -> None:
        token = ApprovalToken(
            approval_id="appr-999",
            approved_by_user_id=42,
            ticket_id=102,
            tool_name="n8n_restart_service",
            arguments_hash=canonical_arguments_hash({"host": "app-01", "service": "nginx"}),
        )
        result = self.registry.invoke(
            tool_name="n8n_restart_service",
            arguments={"host": "db-prod", "service": "postgresql"},
            scope=self.tech_scope,
            ticket_id=102,
            caller_profiles=frozenset({"Super-Admin"}),
            approval=token,
        )
        self.assertEqual(result.status, "pending_approval")
        self.assertEqual(len(self.calls), 0)

    def test_entity_and_profile_scope_enforced(self) -> None:
        other_entity_scope = AccessScope(
            user_id=50,
            entities=frozenset({99}),
            is_technician=True,
        )
        with self.assertRaises(ToolNotAllowedError):
            self.registry.invoke(
                tool_name="n8n_check_vpn_status",
                arguments={"gateway": "gw-1"},
                scope=other_entity_scope,
                ticket_id=103,
                caller_profiles=frozenset({"Super-Admin"}),
            )

        with self.assertRaises(ToolNotAllowedError):
            self.registry.invoke(
                tool_name="n8n_restart_service",
                arguments={"host": "app-01", "service": "nginx"},
                scope=self.tech_scope,
                ticket_id=104,
                caller_profiles=frozenset({"Technician"}),
            )

    def test_schema_validation_rejects_missing_or_extra_fields(self) -> None:
        with self.assertRaises(ToolValidationError):
            self.registry.invoke(
                tool_name="n8n_check_vpn_status",
                arguments={},
                scope=self.tech_scope,
                ticket_id=105,
                caller_profiles=frozenset({"Technician"}),
            )

        with self.assertRaises(ToolValidationError):
            self.registry.invoke(
                tool_name="n8n_check_vpn_status",
                arguments={"gateway": "gw-1", "unexpected": "drop table"},
                scope=self.tech_scope,
                ticket_id=106,
                caller_profiles=frozenset({"Technician"}),
            )

    def test_list_openai_tools_filters_by_caller_scope(self) -> None:
        tech_tools = self.registry.list_openai_tools(
            self.tech_scope, caller_profiles=frozenset({"Technician"})
        )
        names = {t["function"]["name"] for t in tech_tools}
        self.assertIn("dynatrace_list_problems", names)
        self.assertIn("n8n_check_vpn_status", names)
        self.assertNotIn("n8n_restart_service", names)


if __name__ == "__main__":
    unittest.main()
