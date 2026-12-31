"""Programs and engagements."""

from __future__ import annotations

import sqlite3

from pydantic import BaseModel, ConfigDict, Field, field_validator

from rtic.application.context import ServiceContext, parse_actor_label
from rtic.domain.clock import now_text, parse_user_datetime
from rtic.domain.enums import ActorKind, EngagementStatus, Permission
from rtic.domain.ids import new_id
from rtic.domain.models import Actor, Engagement, Program
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed
from rtic.storage import repositories as repo


class CreateProgram(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=10_000)


class CreateEngagement(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    program_id: str = Field(min_length=1)
    name: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=10_000)
    owner: str = Field(min_length=1, max_length=200)
    authorization_ref: str = Field(
        min_length=1,
        max_length=2000,
        description="Reference to the written authorization (contract, SOW, program policy URL).",
    )
    starts_on: str | None = None
    ends_on: str | None = None

    @field_validator("starts_on", "ends_on")
    @classmethod
    def _date(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        try:
            return parse_user_datetime(v).date().isoformat()
        except ValueError as exc:
            raise ValueError(f"invalid date {v!r}: {exc}") from exc


ENGAGEMENT_TRANSITIONS: dict[EngagementStatus, frozenset[EngagementStatus]] = {
    EngagementStatus.PLANNING: frozenset({EngagementStatus.ACTIVE, EngagementStatus.CLOSED}),
    EngagementStatus.ACTIVE: frozenset({EngagementStatus.PAUSED, EngagementStatus.CLOSED}),
    EngagementStatus.PAUSED: frozenset({EngagementStatus.ACTIVE, EngagementStatus.CLOSED}),
    EngagementStatus.CLOSED: frozenset(),
}


def create_program(ctx: ServiceContext, cmd: CreateProgram) -> Program:
    ctx.require(Permission.SETUP, action="program.create", subject_type="program")
    ctx.require_whole_workspace(action="program.create", subject_type="program")
    pid = new_id("prg")
    now = now_text()
    name = ctx.scrub(cmd.name)
    try:
        with ctx.write() as conn:
            conn.execute(
                "INSERT INTO program(id, workspace_id, name, description, created_at, created_by)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (pid, ctx.workspace.id, name, ctx.scrub(cmd.description), now, ctx.actor.id),
            )
            ctx.audit(
                action="program.create",
                subject_type="program",
                subject_id=pid,
                engagement_id=None,
                detail={"name": name},
            )
    except sqlite3.IntegrityError as exc:
        raise Conflict("a program with this name already exists", name=name) from exc
    prog = repo.get_program(ctx.conn, pid)
    assert prog is not None
    return prog


def list_programs(ctx: ServiceContext) -> list[Program]:
    ctx.require(Permission.VIEW, action="program.list", subject_type="program")
    return repo.list_programs(ctx.conn)


def resolve_program(ctx: ServiceContext, ref: str) -> Program:
    ctx.require(Permission.VIEW, action="program.get", subject_type="program")
    prog = repo.get_program(ctx.conn, ref) or repo.find_program_by_name(ctx.conn, ref)
    if prog is None:
        raise NotFound("program not found", program=ref[:200])
    return prog


def create_engagement(ctx: ServiceContext, cmd: CreateEngagement) -> Engagement:
    ctx.require(Permission.SETUP, action="engagement.create", subject_type="engagement")
    ctx.require_whole_workspace(action="engagement.create", subject_type="engagement")
    if repo.get_program(ctx.conn, cmd.program_id) is None:
        raise NotFound("program not found", program_id=cmd.program_id[:64])
    if cmd.starts_on and cmd.ends_on and cmd.starts_on > cmd.ends_on:
        raise ValidationFailed("starts_on must not be after ends_on")
    eid = new_id("eng")
    now = now_text()
    name, authorization_ref = ctx.scrub(cmd.name), ctx.scrub(cmd.authorization_ref)
    try:
        with ctx.write() as conn:
            conn.execute(
                "INSERT INTO engagement(id, workspace_id, program_id, name, objective, owner,"
                " authorization_ref, starts_on, ends_on, created_at, created_by, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    eid,
                    ctx.workspace.id,
                    cmd.program_id,
                    name,
                    ctx.scrub(cmd.objective),
                    ctx.scrub(cmd.owner),
                    authorization_ref,
                    cmd.starts_on,
                    cmd.ends_on,
                    now,
                    ctx.actor.id,
                    now,
                ),
            )
            # The creator approves scope, or, for an agent with setup rights, the human operator
            # who launched it. An agent is never an approver.
            approver: Actor | None = ctx.actor
            if ctx.actor.kind is not ActorKind.HUMAN:
                approver = ctx.operator
            if approver is not None:
                conn.execute(
                    "INSERT INTO engagement_approver(engagement_id, actor_id, added_at, added_by)"
                    " VALUES (?, ?, ?, ?)",
                    (eid, approver.id, now, ctx.actor.id),
                )
            ctx.audit(
                action="engagement.create",
                subject_type="engagement",
                subject_id=eid,
                engagement_id=eid,
                detail={"name": name, "authorization_ref": authorization_ref},
            )
    except sqlite3.IntegrityError as exc:
        raise Conflict("an engagement with this name already exists in the program") from exc
    return ctx.engagement(eid)


def list_engagements(ctx: ServiceContext, program_id: str | None = None) -> list[Engagement]:
    ctx.require(Permission.VIEW, action="engagement.list", subject_type="engagement")
    items = repo.list_engagements(ctx.conn, program_id=program_id, limit=1000)
    if ctx.allowed_engagements is not None:
        items = [e for e in items if e.id in ctx.allowed_engagements]
    return items


def get_engagement(ctx: ServiceContext, engagement_id: str) -> Engagement:
    ctx.require(Permission.VIEW, action="engagement.get", subject_type="engagement")
    return ctx.engagement(engagement_id)


def set_status(
    ctx: ServiceContext, engagement_id: str, status: EngagementStatus, expected_row_version: int
) -> Engagement:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT,
        action="engagement.set_status",
        subject_type="engagement",
        subject_id=eng.id,
        engagement_id=eng.id,
    )
    if status not in ENGAGEMENT_TRANSITIONS[eng.status]:
        raise InvalidTransition(
            f"engagement cannot move from '{eng.status.value}' to '{status.value}'"
        )
    with ctx.write() as conn:
        cur = conn.execute(
            "UPDATE engagement SET status = ?, updated_at = ?, row_version = row_version + 1"
            " WHERE id = ? AND row_version = ?",
            (status.value, now_text(), eng.id, expected_row_version),
        )
        if cur.rowcount != 1:
            raise Conflict(
                "engagement was modified concurrently; reload and retry",
                expected_row_version=expected_row_version,
            )
        ctx.audit(
            action="engagement.set_status",
            subject_type="engagement",
            subject_id=eng.id,
            engagement_id=eng.id,
            detail={"from": eng.status.value, "to": status.value},
        )
    return ctx.engagement(eng.id)


def add_approver(ctx: ServiceContext, engagement_id: str, actor_label: str) -> Engagement:
    eng = ctx.engagement(engagement_id)
    # Changing who may approve scope is itself an approval-class action.
    ctx.require(
        Permission.APPROVE_SCOPE,
        action="engagement.add_approver",
        subject_type="engagement",
        subject_id=eng.id,
        engagement_id=eng.id,
    )
    if not repo.is_approver(ctx.conn, eng.id, ctx.actor.id):
        raise ctx.deny(
            "only a designated approver can designate further approvers",
            action="engagement.add_approver",
            subject_type="engagement",
            subject_id=eng.id,
            engagement_id=eng.id,
        )
    kind, name = parse_actor_label(actor_label)
    if kind is not ActorKind.HUMAN:
        raise ValidationFailed("only human actors can be scope approvers")
    target = repo.find_actor(ctx.conn, kind, name)
    with ctx.write() as conn:
        if target is None:
            target_id = new_id("act")
            conn.execute(
                "INSERT INTO actor(id, workspace_id, kind, name, created_at) VALUES (?,?,?,?,?)",
                (target_id, ctx.workspace.id, kind.value, name, now_text()),
            )
        else:
            target_id = target.id
        conn.execute(
            "INSERT INTO engagement_approver(engagement_id, actor_id, added_at, added_by)"
            " VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (eng.id, target_id, now_text(), ctx.actor.id),
        )
        ctx.audit(
            action="engagement.add_approver",
            subject_type="engagement",
            subject_id=eng.id,
            engagement_id=eng.id,
            detail={"approver": actor_label},
        )
    return ctx.engagement(eng.id)
