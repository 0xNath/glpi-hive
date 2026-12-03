"""Hybrid OpenAI-compatible HTTP client and sensitivity-aware router.

Supports on-premise endpoints (Ollama, vLLM, llama.cpp) and cloud APIs
(Mistral, Azure OpenAI, OpenAI) simultaneously over ``/v1/chat/completions``
and ``/v1/embeddings``.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Literal

from .config import LLMProfile, RoutingPolicy

Sensitivity = Literal["public", "internal", "restricted"]


class RoutingError(RuntimeError):
    """Raised when no policy-compliant LLM profile is available."""


class LLMRouter:
    """Selects an LLM profile based on entity and sensitivity policy."""

    def __init__(self, profiles: dict[str, LLMProfile], policy: RoutingPolicy) -> None:
        self._profiles = dict(profiles)
        self._policy = policy

    def _first_local_profile(self, preferred: str) -> LLMProfile:
        candidate = self._profiles.get(preferred)
        if candidate is not None and candidate.is_local:
            return candidate
        for profile in self._profiles.values():
            if profile.is_local:
                return profile
        raise RoutingError("Policy requires a local LLM profile, but none is configured")

    def select_chat_profile(
        self,
        *,
        entity_id: int,
        sensitivity: Sensitivity = "internal",
        preferred_profile: str | None = None,
    ) -> LLMProfile:
        target_name = preferred_profile or self._policy.default_chat_profile
        must_stay_local = (
            entity_id in self._policy.local_only_entities
            or (sensitivity == "restricted" and self._policy.force_local_for_restricted)
        )

        if must_stay_local:
            return self._first_local_profile(target_name)

        profile = self._profiles.get(target_name)
        if profile is None:
            raise RoutingError(f"Unknown LLM profile: {target_name}")
        return profile

    def select_embedding_profile(self, *, entity_id: int) -> LLMProfile:
        target_name = self._policy.default_embedding_profile
        must_stay_local = (
            self._policy.force_local_for_embeddings
            or entity_id in self._policy.local_only_entities
        )
        if must_stay_local:
            return self._first_local_profile(target_name)

        profile = self._profiles.get(target_name)
        if profile is None:
            raise RoutingError(f"Unknown embedding profile: {target_name}")
        return profile


class OpenAICompatClient:
    """Minimal stdlib OpenAI-compatible client for chat completions and embeddings."""

    def _post_json(self, profile: LLMProfile, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = profile.base_url.rstrip("/") + path
        headers = {"Content-Type": "application/json"}
        if profile.api_key:
            headers["Authorization"] = f"Bearer {profile.api_key}"

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=profile.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def chat_completions(
        self,
        profile: LLMProfile,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.2,
    ) -> dict[str, Any]:
        return self._post_json(
            profile,
            "/chat/completions",
            {
                "model": profile.model,
                "messages": messages,
                "temperature": temperature,
            },
        )

    def embeddings(self, profile: LLMProfile, texts: list[str]) -> dict[str, Any]:
        return self._post_json(
            profile,
            "/embeddings",
            {
                "model": profile.model,
                "input": texts,
            },
        )
