"""Job envelope decoding and handler dispatch for the glpi-hive worker."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from .acl import AccessScope


@dataclass(frozen=True)
class JobEnvelope:
    """Normalized job produced by GlpiPlugin\\Hive\\JobQueue."""

    schema_version: int
    job_id: str
    job_type: str
    sensitivity: str
    created_at: str
    caller_scope: AccessScope
    payload: dict[str, Any]

    @classmethod
    def from_json(cls, raw: str) -> JobEnvelope:
        data = json.loads(raw)
        if int(data.get("schema_version", 0)) != 1:
            raise ValueError(f"Unsupported schema_version: {data.get('schema_version')!r}")

        job_type = str(data.get("job_type", "")).strip()
        if not job_type:
            raise ValueError("job_type must not be empty")

        return cls(
            schema_version=1,
            job_id=str(data["job_id"]),
            job_type=job_type,
            sensitivity=str(data.get("sensitivity", "internal")),
            created_at=str(data.get("created_at", "")),
            caller_scope=AccessScope.from_dict(data.get("caller_scope", {})),
            payload=dict(data.get("payload", {})),
        )


JobHandler = Callable[[JobEnvelope], Any]


class JobDispatcher:
    """In-memory dispatcher mapping ``job_type`` strings to handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, JobHandler] = {}

    def register(self, job_type: str, handler: JobHandler) -> None:
        self._handlers[job_type] = handler

    def dispatch_raw(self, raw_json: str) -> Any:
        envelope = JobEnvelope.from_json(raw_json)
        handler = self._handlers.get(envelope.job_type)
        if handler is None:
            raise KeyError(f"No handler registered for job_type={envelope.job_type!r}")
        return handler(envelope)
