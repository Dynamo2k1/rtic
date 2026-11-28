"""Typed read models shared by every interface. Frozen: mutations go through services."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rtic.domain.enums import (
    ActorKind,
    Decision,
    EngagementStatus,
    RuleEffect,
    RuleKind,
    ScopeStatus,
)


class Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Actor(Record):
    id: str
    kind: ActorKind
    name: str

    @property
    def label(self) -> str:
        return f"{self.kind.value}:{self.name}"


class Workspace(Record):
    id: str
    name: str
    created_at: str


class Program(Record):
    id: str
    name: str
    description: str
    created_at: str
    created_by: str
    row_version: int


class Engagement(Record):
    id: str
    program_id: str
    name: str
    objective: str
    owner: str
    authorization_ref: str
    starts_on: str | None
    ends_on: str | None
    status: EngagementStatus
    created_at: str
    created_by: str
    updated_at: str
    row_version: int
    approvers: tuple[str, ...] = ()


class PortRange(Record):
    start: int = Field(ge=1, le=65535)
    end: int = Field(ge=1, le=65535)

    def contains(self, port: int) -> bool:
        return self.start <= port <= self.end

    def __str__(self) -> str:
        return str(self.start) if self.start == self.end else f"{self.start}-{self.end}"


class ScopeRule(Record):
    id: str
    scope_version_id: str
    effect: RuleEffect
    kind: RuleKind
    value_raw: str
    value_norm: str
    ports: tuple[PortRange, ...] | None = None
    schemes: tuple[str, ...] | None = None
    note: str = ""
    position: int = 0


class ScopeVersion(Record):
    id: str
    engagement_id: str
    version_no: int
    status: ScopeStatus
    based_on_id: str | None
    source_ref: str
    source_sha256: str | None
    notes: str
    effective_from: str | None
    expires_at: str | None
    permitted_activities: tuple[str, ...]
    prohibited_activities: tuple[str, ...]
    constraints_text: str
    retention_text: str
    created_at: str
    created_by: str
    approved_at: str | None
    approved_by: str | None
    row_version: int
    rules: tuple[ScopeRule, ...] = ()


class ScopeDecision(Record):
    """Result of deterministic scope classification. Never produced by an LLM."""

    decision: Decision
    target: str
    normalized_target: dict[str, Any] | None
    matched_rule_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    engagement_id: str
    scope_version_id: str | None
    scope_version_no: int | None
    scope_status: ScopeStatus | None
    authorizes_new_work: bool
    evaluated_at: str
    policy_engine_version: str


class AuditEvent(Record):
    id: str
    seq: int
    engagement_id: str | None
    actor_id: str
    action: str
    subject_type: str
    subject_id: str | None
    outcome: str
    detail: dict[str, Any]
    request_id: str | None
    created_at: str
