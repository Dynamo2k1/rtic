"""Row <-> model mapping and parameterized queries. No permission logic lives here."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from rtic.domain.enums import ActorKind, EngagementStatus, RuleEffect, RuleKind, ScopeStatus
from rtic.domain.models import (
    Actor,
    AuditEvent,
    Engagement,
    PortRange,
    Program,
    ScopeRule,
    ScopeVersion,
    Workspace,
)

# ----------------------------------------------------------------- workspace / actors


def get_workspace(conn: sqlite3.Connection) -> Workspace | None:
    row = conn.execute("SELECT id, name, created_at FROM workspace").fetchone()
    return Workspace(**dict(row)) if row else None


def actor_from_row(row: sqlite3.Row) -> Actor:
    return Actor(id=row["id"], kind=ActorKind(row["kind"]), name=row["name"])


def find_actor(conn: sqlite3.Connection, kind: ActorKind, name: str) -> Actor | None:
    row = conn.execute(
        "SELECT id, kind, name FROM actor WHERE kind = ? AND name = ?", (kind.value, name)
    ).fetchone()
    return actor_from_row(row) if row else None


def get_actor(conn: sqlite3.Connection, actor_id: str) -> Actor | None:
    row = conn.execute("SELECT id, kind, name FROM actor WHERE id = ?", (actor_id,)).fetchone()
    return actor_from_row(row) if row else None


# ----------------------------------------------------------------- programs


def program_from_row(row: sqlite3.Row) -> Program:
    return Program(
        id=row["id"],
        name=row["name"],
        description=row["description"],
        created_at=row["created_at"],
        created_by=row["created_by"],
        row_version=row["row_version"],
    )


def get_program(conn: sqlite3.Connection, program_id: str) -> Program | None:
    row = conn.execute("SELECT * FROM program WHERE id = ?", (program_id,)).fetchone()
    return program_from_row(row) if row else None


def find_program_by_name(conn: sqlite3.Connection, name: str) -> Program | None:
    row = conn.execute("SELECT * FROM program WHERE name = ?", (name,)).fetchone()
    return program_from_row(row) if row else None


def list_programs(conn: sqlite3.Connection) -> list[Program]:
    rows = conn.execute("SELECT * FROM program ORDER BY created_at, id").fetchall()
    return [program_from_row(r) for r in rows]


# ----------------------------------------------------------------- engagements


def engagement_from_row(conn: sqlite3.Connection, row: sqlite3.Row) -> Engagement:
    approvers = tuple(
        r[0]
        for r in conn.execute(
            "SELECT a.kind || ':' || a.name FROM engagement_approver ea"
            " JOIN actor a ON a.id = ea.actor_id WHERE ea.engagement_id = ?"
            " ORDER BY a.kind, a.name",
            (row["id"],),
        )
    )
    return Engagement(
        id=row["id"],
        program_id=row["program_id"],
        name=row["name"],
        objective=row["objective"],
        owner=row["owner"],
        authorization_ref=row["authorization_ref"],
        starts_on=row["starts_on"],
        ends_on=row["ends_on"],
        status=EngagementStatus(row["status"]),
        created_at=row["created_at"],
        created_by=row["created_by"],
        updated_at=row["updated_at"],
        row_version=row["row_version"],
        approvers=approvers,
    )


def get_engagement(conn: sqlite3.Connection, engagement_id: str) -> Engagement | None:
    row = conn.execute("SELECT * FROM engagement WHERE id = ?", (engagement_id,)).fetchone()
    return engagement_from_row(conn, row) if row else None


def list_engagements(
    conn: sqlite3.Connection, *, program_id: str | None = None, limit: int = 100
) -> list[Engagement]:
    if program_id:
        rows = conn.execute(
            "SELECT * FROM engagement WHERE program_id = ? ORDER BY created_at, id LIMIT ?",
            (program_id, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM engagement ORDER BY created_at, id LIMIT ?", (limit,)
        ).fetchall()
    return [engagement_from_row(conn, r) for r in rows]


def is_approver(conn: sqlite3.Connection, engagement_id: str, actor_id: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM engagement_approver WHERE engagement_id = ? AND actor_id = ?",
            (engagement_id, actor_id),
        ).fetchone()
        is not None
    )


# ----------------------------------------------------------------- scope


def _json_tuple(text: str | None) -> tuple[Any, ...] | None:
    if text is None:
        return None
    value = json.loads(text)
    return tuple(value)


def rule_from_row(row: sqlite3.Row) -> ScopeRule:
    ports_raw = _json_tuple(row["ports"])
    ports = (
        tuple(PortRange(start=int(p[0]), end=int(p[1])) for p in ports_raw)
        if ports_raw is not None
        else None
    )
    schemes = _json_tuple(row["schemes"])
    return ScopeRule(
        id=row["id"],
        scope_version_id=row["scope_version_id"],
        effect=RuleEffect(row["effect"]),
        kind=RuleKind(row["kind"]),
        value_raw=row["value_raw"],
        value_norm=row["value_norm"],
        ports=ports,
        schemes=tuple(str(s) for s in schemes) if schemes is not None else None,
        note=row["note"],
        position=row["position"],
    )


def list_rules(conn: sqlite3.Connection, scope_version_id: str) -> tuple[ScopeRule, ...]:
    rows = conn.execute(
        "SELECT * FROM scope_rule WHERE scope_version_id = ? ORDER BY position, id",
        (scope_version_id,),
    ).fetchall()
    return tuple(rule_from_row(r) for r in rows)


def scope_from_row(conn: sqlite3.Connection, row: sqlite3.Row) -> ScopeVersion:
    return ScopeVersion(
        id=row["id"],
        engagement_id=row["engagement_id"],
        version_no=row["version_no"],
        status=ScopeStatus(row["status"]),
        based_on_id=row["based_on_id"],
        source_ref=row["source_ref"],
        source_sha256=row["source_sha256"],
        notes=row["notes"],
        effective_from=row["effective_from"],
        expires_at=row["expires_at"],
        permitted_activities=tuple(json.loads(row["permitted_activities"])),
        prohibited_activities=tuple(json.loads(row["prohibited_activities"])),
        constraints_text=row["constraints_text"],
        retention_text=row["retention_text"],
        created_at=row["created_at"],
        created_by=row["created_by"],
        approved_at=row["approved_at"],
        approved_by=row["approved_by"],
        row_version=row["row_version"],
        rules=list_rules(conn, row["id"]),
    )


def get_scope_version(
    conn: sqlite3.Connection, engagement_id: str, scope_version_id: str
) -> ScopeVersion | None:
    row = conn.execute(
        "SELECT * FROM scope_version WHERE id = ? AND engagement_id = ?",
        (scope_version_id, engagement_id),
    ).fetchone()
    return scope_from_row(conn, row) if row else None


def get_scope_by_status(
    conn: sqlite3.Connection, engagement_id: str, status: ScopeStatus
) -> ScopeVersion | None:
    row = conn.execute(
        "SELECT * FROM scope_version WHERE engagement_id = ? AND status = ?"
        " ORDER BY version_no DESC LIMIT 1",
        (engagement_id, status.value),
    ).fetchone()
    return scope_from_row(conn, row) if row else None


def get_scope_by_number(
    conn: sqlite3.Connection, engagement_id: str, version_no: int
) -> ScopeVersion | None:
    row = conn.execute(
        "SELECT * FROM scope_version WHERE engagement_id = ? AND version_no = ?",
        (engagement_id, version_no),
    ).fetchone()
    return scope_from_row(conn, row) if row else None


def list_scope_versions(conn: sqlite3.Connection, engagement_id: str) -> list[ScopeVersion]:
    rows = conn.execute(
        "SELECT * FROM scope_version WHERE engagement_id = ? ORDER BY version_no",
        (engagement_id,),
    ).fetchall()
    return [scope_from_row(conn, r) for r in rows]


def next_scope_number(conn: sqlite3.Connection, engagement_id: str) -> int:
    row = conn.execute(
        "SELECT COALESCE(MAX(version_no), 0) + 1 FROM scope_version WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchone()
    return int(row[0])


# ----------------------------------------------------------------- audit


def audit_from_row(row: sqlite3.Row) -> AuditEvent:
    return AuditEvent(
        id=row["id"],
        seq=row["seq"],
        engagement_id=row["engagement_id"],
        actor_id=row["actor_id"],
        action=row["action"],
        subject_type=row["subject_type"],
        subject_id=row["subject_id"],
        outcome=row["outcome"],
        detail=json.loads(row["detail"]),
        request_id=row["request_id"],
        created_at=row["created_at"],
    )


def list_audit(
    conn: sqlite3.Connection,
    *,
    engagement_id: str | None,
    after_seq: int = 0,
    limit: int = 100,
) -> list[AuditEvent]:
    if engagement_id is None:
        rows = conn.execute(
            "SELECT * FROM audit_event WHERE seq > ? ORDER BY seq LIMIT ?", (after_seq, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM audit_event WHERE engagement_id = ? AND seq > ? ORDER BY seq LIMIT ?",
            (engagement_id, after_seq, limit),
        ).fetchall()
    return [audit_from_row(r) for r in rows]
