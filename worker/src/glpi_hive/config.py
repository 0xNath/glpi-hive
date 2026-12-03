"""Worker configuration models and environment loader."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class LLMProfile:
    """An OpenAI-compatible LLM or embedding endpoint (on-premise or cloud)."""

    name: str
    base_url: str
    model: str
    is_local: bool = True
    api_key: str = ""
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class RoutingPolicy:
    """Routing rules choosing between on-premise and cloud LLM profiles."""

    default_chat_profile: str = "local-chat"
    default_embedding_profile: str = "local-embed"
    local_only_entities: frozenset[int] = field(default_factory=frozenset)
    force_local_for_restricted: bool = True
    force_local_for_embeddings: bool = True


@dataclass(frozen=True)
class WorkerConfig:
    """Top-level configuration for the glpi-hive worker."""

    valkey_url: str = "unix:///run/valkey/valkey.sock"
    valkey_db: int = 6
    valkey_username: str = "rt-ai"
    valkey_password: str = ""
    queue_prefix: str = "ai:queue:"
    profiles: dict[str, LLMProfile] = field(default_factory=dict)
    routing: RoutingPolicy = field(default_factory=RoutingPolicy)

    @classmethod
    def from_env(cls) -> WorkerConfig:
        local_url = os.environ.get("HIVE_LOCAL_LLM_URL", "http://127.0.0.1:11434/v1")
        profiles: dict[str, LLMProfile] = {
            "local-chat": LLMProfile(
                name="local-chat",
                base_url=local_url,
                model=os.environ.get("HIVE_LOCAL_CHAT_MODEL", "mistral:7b"),
                is_local=True,
            ),
            "local-embed": LLMProfile(
                name="local-embed",
                base_url=local_url,
                model=os.environ.get("HIVE_LOCAL_EMBED_MODEL", "nomic-embed-text"),
                is_local=True,
            ),
        }

        cloud_url = os.environ.get("HIVE_CLOUD_LLM_URL", "").strip()
        if cloud_url:
            profiles["cloud-chat"] = LLMProfile(
                name="cloud-chat",
                base_url=cloud_url,
                model=os.environ.get("HIVE_CLOUD_CHAT_MODEL", "mistral-small-latest"),
                is_local=False,
                api_key=os.environ.get("HIVE_CLOUD_LLM_API_KEY", ""),
            )

        raw_local_entities = os.environ.get("HIVE_LOCAL_ONLY_ENTITIES", "").strip()
        local_only_entities = frozenset(
            int(part) for part in raw_local_entities.split(",") if part.strip().isdigit()
        )

        return cls(
            valkey_url=os.environ.get("HIVE_VALKEY_URL", "unix:///run/valkey/valkey.sock"),
            valkey_db=int(os.environ.get("HIVE_VALKEY_DB", "6")),
            valkey_username=os.environ.get("HIVE_VALKEY_USERNAME", "rt-ai"),
            valkey_password=os.environ.get("HIVE_VALKEY_PASSWORD", ""),
            queue_prefix=os.environ.get("HIVE_QUEUE_PREFIX", "ai:queue:"),
            profiles=profiles,
            routing=RoutingPolicy(
                default_chat_profile=os.environ.get("HIVE_DEFAULT_CHAT_PROFILE", "local-chat"),
                default_embedding_profile=os.environ.get(
                    "HIVE_DEFAULT_EMBED_PROFILE", "local-embed"
                ),
                local_only_entities=local_only_entities,
            ),
        )
