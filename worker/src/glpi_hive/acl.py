"""Mandatory ACL-before-LLM filtering for RAG chunks.

GLPI is the sole authority on identity and rights. Every indexed chunk carries
``entities_id``, ``groups``, and ``visibility`` metadata and MUST pass through
``filter_chunks()`` before any text is included in an LLM prompt.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Literal

Visibility = Literal["public", "internal", "private"]
VALID_VISIBILITIES: frozenset[str] = frozenset({"public", "internal", "private"})


@dataclass(frozen=True)
class AccessScope:
    """GLPI-verified access scope stamped onto a job by the PHP plugin."""

    user_id: int
    entities: frozenset[int]
    groups: frozenset[int] = field(default_factory=frozenset)
    can_see_private: bool = False
    is_technician: bool = True

    @classmethod
    def from_dict(cls, data: dict) -> AccessScope:
        return cls(
            user_id=int(data.get("user_id", 0)),
            entities=frozenset(int(e) for e in data.get("entities", [])),
            groups=frozenset(int(g) for g in data.get("groups", [])),
            can_see_private=bool(data.get("can_see_private", False)),
            is_technician=bool(data.get("is_technician", True)),
        )


@dataclass(frozen=True)
class DocumentChunk:
    """A RAG chunk carrying mandatory GLPI access control metadata."""

    chunk_id: str
    text: str
    entities_id: int
    groups: frozenset[int] = field(default_factory=frozenset)
    visibility: Visibility = "internal"
    source_ref: str = ""


def is_chunk_allowed(chunk: DocumentChunk, scope: AccessScope) -> bool:
    """Return True iff ``scope`` is authorized to view ``chunk``."""
    if chunk.visibility not in VALID_VISIBILITIES:
        return False

    if chunk.entities_id not in scope.entities:
        return False

    if chunk.visibility == "private":
        if not scope.can_see_private:
            return False
    elif chunk.visibility == "internal":
        if not scope.is_technician:
            return False

    # If the chunk is scoped to specific GLPI groups, caller must belong to at least one.
    if chunk.groups and not (chunk.groups & scope.groups):
        return False

    return True


def filter_chunks(
    chunks: Iterable[DocumentChunk],
    scope: AccessScope,
) -> list[DocumentChunk]:
    """Filter candidate RAG chunks strictly BEFORE passing any text to an LLM."""
    return [chunk for chunk in chunks if is_chunk_allowed(chunk, scope)]
