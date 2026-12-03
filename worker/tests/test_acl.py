"""Unit tests for ACL-before-LLM filtering and local-only hybrid LLM routing."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

# Allow running directly with `python3 -m unittest discover -s worker/tests` without install.
WORKER_SRC = Path(__file__).resolve().parents[1] / "src"
if str(WORKER_SRC) not in sys.path:
    sys.path.insert(0, str(WORKER_SRC))

from glpi_hive.acl import AccessScope, DocumentChunk, filter_chunks  # noqa: E402
from glpi_hive.config import LLMProfile, RoutingPolicy  # noqa: E402
from glpi_hive.llm import LLMRouter, RoutingError  # noqa: E402
from glpi_hive.queue import JobDispatcher, JobEnvelope  # noqa: E402


class TestAclBeforeLlm(unittest.TestCase):
    def setUp(self) -> None:
        self.chunks = [
            DocumentChunk(
                chunk_id="c-public-e1",
                text="VPN setup guide",
                entities_id=1,
                groups=frozenset(),
                visibility="public",
            ),
            DocumentChunk(
                chunk_id="c-internal-e1-g10",
                text="Runbook for team 10",
                entities_id=1,
                groups=frozenset({10}),
                visibility="internal",
            ),
            DocumentChunk(
                chunk_id="c-private-e1-g10",
                text="Private post-mortem for team 10",
                entities_id=1,
                groups=frozenset({10}),
                visibility="private",
            ),
            DocumentChunk(
                chunk_id="c-public-e2",
                text="Other entity document",
                entities_id=2,
                groups=frozenset(),
                visibility="public",
            ),
        ]

    def test_cross_entity_chunks_are_excluded(self) -> None:
        scope = AccessScope(
            user_id=7,
            entities=frozenset({1}),
            groups=frozenset({10}),
            can_see_private=True,
            is_technician=True,
        )
        allowed_ids = [c.chunk_id for c in filter_chunks(self.chunks, scope)]
        self.assertEqual(
            allowed_ids,
            ["c-public-e1", "c-internal-e1-g10", "c-private-e1-g10"],
        )

    def test_private_chunks_require_can_see_private(self) -> None:
        scope = AccessScope(
            user_id=8,
            entities=frozenset({1}),
            groups=frozenset({10}),
            can_see_private=False,
            is_technician=True,
        )
        allowed_ids = [c.chunk_id for c in filter_chunks(self.chunks, scope)]
        self.assertEqual(allowed_ids, ["c-public-e1", "c-internal-e1-g10"])

    def test_group_restriction_blocks_other_teams(self) -> None:
        scope = AccessScope(
            user_id=9,
            entities=frozenset({1}),
            groups=frozenset({99}),
            can_see_private=True,
            is_technician=True,
        )
        allowed_ids = [c.chunk_id for c in filter_chunks(self.chunks, scope)]
        self.assertEqual(allowed_ids, ["c-public-e1"])

    def test_requester_sees_only_public_chunks(self) -> None:
        scope = AccessScope(
            user_id=10,
            entities=frozenset({1}),
            groups=frozenset({10}),
            can_see_private=False,
            is_technician=False,
        )
        allowed_ids = [c.chunk_id for c in filter_chunks(self.chunks, scope)]
        self.assertEqual(allowed_ids, ["c-public-e1"])


class TestHybridLlmRouting(unittest.TestCase):
    def setUp(self) -> None:
        self.profiles = {
            "local-chat": LLMProfile(
                name="local-chat",
                base_url="http://127.0.0.1:11434/v1",
                model="mistral:7b",
                is_local=True,
            ),
            "cloud-chat": LLMProfile(
                name="cloud-chat",
                base_url="https://api.mistral.ai/v1",
                model="mistral-small-latest",
                is_local=False,
                api_key="test-key",
            ),
        }
        self.policy = RoutingPolicy(
            default_chat_profile="cloud-chat",
            default_embedding_profile="local-chat",
            local_only_entities=frozenset({42}),
            force_local_for_restricted=True,
            force_local_for_embeddings=True,
        )
        self.router = LLMRouter(self.profiles, self.policy)

    def test_restricted_payload_is_forced_to_local_model(self) -> None:
        selected = self.router.select_chat_profile(
            entity_id=1,
            sensitivity="restricted",
            preferred_profile="cloud-chat",
        )
        self.assertTrue(selected.is_local)
        self.assertEqual(selected.name, "local-chat")

    def test_local_only_entity_never_routes_to_cloud(self) -> None:
        selected = self.router.select_chat_profile(
            entity_id=42,
            sensitivity="public",
            preferred_profile="cloud-chat",
        )
        self.assertTrue(selected.is_local)

    def test_restricted_payload_fails_closed_if_no_local_profile(self) -> None:
        cloud_only = LLMRouter({"cloud-chat": self.profiles["cloud-chat"]}, self.policy)
        with self.assertRaises(RoutingError):
            cloud_only.select_chat_profile(entity_id=1, sensitivity="restricted")

    def test_public_payload_in_standard_entity_can_use_cloud(self) -> None:
        selected = self.router.select_chat_profile(entity_id=1, sensitivity="public")
        self.assertEqual(selected.name, "cloud-chat")


class TestQueueEnvelope(unittest.TestCase):
    def test_roundtrip_from_php_envelope_format(self) -> None:
        raw = json.dumps(
            {
                "schema_version": 1,
                "job_id": "abc123",
                "job_type": "ticket.mention",
                "sensitivity": "restricted",
                "created_at": "2026-12-03T22:00:00Z",
                "caller_scope": {
                    "user_id": 42,
                    "entities": [1, 2],
                    "groups": [10],
                    "can_see_private": True,
                },
                "payload": {"ticket_id": 555},
            }
        )
        dispatcher = JobDispatcher()
        captured: list[JobEnvelope] = []
        dispatcher.register("ticket.mention", captured.append)
        dispatcher.dispatch_raw(raw)

        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].caller_scope.entities, frozenset({1, 2}))
        self.assertTrue(captured[0].caller_scope.can_see_private)
        self.assertEqual(captured[0].payload["ticket_id"], 555)


if __name__ == "__main__":
    unittest.main()
