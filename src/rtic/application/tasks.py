"""Review-task leases (spec §11 work coordination, §12 concurrency).

A task is a coordination record for documentation or review work. Claiming it takes a bounded
lease: one atomic conditional UPDATE inside ``BEGIN IMMEDIATE``, so concurrent claims produce
exactly one winner. An expired lease can be claimed by someone else. A claim never grants any
permission: an agent holding a triage task still cannot triage, review or approve anything.
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rtic.application.context import ServiceContext
from rtic.domain.clock import now_text, to_text, utcnow
from rtic.domain.enums import Permission
from rtic.domain.ids import new_id
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed

DEFAULT_LEASE_SECONDS = 900
MIN_LEASE_SECONDS = 60
MAX_LEASE_SECONDS = 7200
KINDS = ("triage_change", "review_obligation", "review_proposal", "review_finding", "documentation")
STATUSES = ("open", "claimed", "done", "cancelled")


def _now() -> str:
    return to_text(utcnow())


class CreateTask(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: str = Field(pattern="^(" + "|".join(KINDS) + ")$")
    title: str = Field(min_length=1, max_length=300)
    subject_id: str | None = Field(default=None, min_length=1, max_length=64)
    note: str = Field(default="", max_length=4000)


def _view(row: sqlite3.Row, now: str) -> dict[str, Any]:
    out = dict(row)
    out["claimed_by_label"] = (
        _actor_label_cache.get(row["claimed_by"]) if row["claimed_by"] else None
    )
    if row["status"] == "claimed":
        active = row["lease_expires_at"] > now
        out["lease_active"] = active
        out["effective_status"] = "claimed" if active else "lease_expired"
    else:
        out["lease_active"] = False
        out["effective_status"] = row["status"]
    return out


_actor_label_cache: dict[str, str] = {}


def _labels(conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> None:
    ids = sorted({r["claimed_by"] for r in rows if r["claimed_by"]} - set(_actor_label_cache))
    for actor_id in ids:
        row = conn.execute("SELECT kind, name FROM actor WHERE id = ?", (actor_id,)).fetchone()
        if row:
            _actor_label_cache[actor_id] = f"{row['kind']}:{row['name']}"


def _load(ctx: ServiceContext, eid: str, task_id: str) -> sqlite3.Row:
    row: sqlite3.Row | None = ctx.conn.execute(
        "SELECT * FROM review_task WHERE id = ? AND engagement_id = ?", (task_id, eid)
    ).fetchone()
    if row is None:
        raise NotFound("review task not found in this engagement")
    return row


def _views(ctx: ServiceContext, rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    _labels(ctx.conn, rows)
    now = _now()
    return [_view(r, now) for r in rows]


# ------------------------------------------------------------------ internal (no permission check)


def ensure_task(ctx: ServiceContext, eid: str, *, kind: str, subject_id: str, title: str) -> str:
    """Create an active task for a subject unless one exists (inside the caller's transaction)."""
    row = ctx.conn.execute(
        "SELECT id FROM review_task WHERE engagement_id = ? AND kind = ? AND subject_id = ?"
        " AND status IN ('open', 'claimed')",
        (eid, kind, subject_id),
    ).fetchone()
    if row:
        return str(row[0])
    tid = new_id("tsk")
    ctx.conn.execute(
        "INSERT INTO review_task(id, engagement_id, kind, subject_id, title, created_at,"
        " created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (tid, eid, kind, subject_id, title[:300], now_text(), ctx.actor.id),
    )
    return tid


def close_for_subject(
    ctx: ServiceContext, eid: str, *, kind: str, subject_id: str, note: str
) -> int:
    """Mark the active task for a subject done because its work was decided (in a transaction)."""
    cur = ctx.conn.execute(
        "UPDATE review_task SET status = 'done', claimed_by = NULL, lease_expires_at = NULL,"
        " closed_at = ?, closed_by = ?,"
        " note = CASE WHEN note = '' THEN ? ELSE note || char(10) || ? END,"
        " row_version = row_version + 1 WHERE engagement_id = ? AND kind = ?"
        " AND subject_id = ? AND status IN ('open', 'claimed')",
        (now_text(), ctx.actor.id, note[:500], note[:500], eid, kind, subject_id),
    )
    return int(cur.rowcount)


# ------------------------------------------------------------------ services


def create_task(ctx: ServiceContext, engagement_id: str, cmd: CreateTask) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT, action="task.create", subject_type="review_task", engagement_id=eng.id
    )
    tid = new_id("tsk")
    with ctx.write() as conn:
        try:
            conn.execute(
                "INSERT INTO review_task(id, engagement_id, kind, subject_id, title, note,"
                " created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    tid,
                    eng.id,
                    cmd.kind,
                    cmd.subject_id,
                    ctx.scrub(cmd.title),
                    ctx.scrub(cmd.note),
                    now_text(),
                    ctx.actor.id,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise Conflict("an active task of this kind already exists for the subject") from exc
        ctx.audit(
            action="task.create",
            subject_type="review_task",
            subject_id=tid,
            engagement_id=eng.id,
            detail={"kind": cmd.kind, "subject_id": cmd.subject_id},
        )
    return get_task(ctx, eng.id, tid)


def get_task(ctx: ServiceContext, engagement_id: str, task_id: str) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="task.get", subject_type="review_task", engagement_id=eng.id
    )
    return _views(ctx, [_load(ctx, eng.id, task_id)])[0]


def list_tasks(
    ctx: ServiceContext,
    engagement_id: str,
    *,
    status: str | None = None,
    kind: str | None = None,
    after: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """``status`` may also be 'available' (open, or claimed with an expired lease)."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="task.list", subject_type="review_task", engagement_id=eng.id
    )
    lim = max(1, min(limit, 100))
    clauses, params = ["engagement_id = ?"], [eng.id]
    if status == "available":
        clauses.append("(status = 'open' OR (status = 'claimed' AND lease_expires_at <= ?))")
        params.append(_now())
    elif status is not None:
        if status not in STATUSES:
            raise ValidationFailed(f"invalid task status {status!r}")
        clauses.append("status = ?")
        params.append(status)
    if kind is not None:
        if kind not in KINDS:
            raise ValidationFailed(f"invalid task kind {kind!r}")
        clauses.append("kind = ?")
        params.append(kind)
    if after:
        clauses.append("id > ?")
        params.append(after)
    rows = ctx.conn.execute(
        f"SELECT * FROM review_task WHERE {' AND '.join(clauses)} ORDER BY id LIMIT ?",  # noqa: S608
        (*params, lim + 1),
    ).fetchall()
    items = _views(ctx, rows[:lim])
    return {
        "items": items,
        "next_cursor": items[-1]["id"] if len(rows) > lim else None,
        "limit": lim,
    }


def claim(
    ctx: ServiceContext,
    engagement_id: str,
    task_id: str,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> dict[str, Any]:
    """Atomically claim (or renew your own claim on) a task. One winner under contention."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.CLAIM_TASK,
        action="task.claim",
        subject_type="review_task",
        subject_id=task_id,
        engagement_id=eng.id,
    )
    if not MIN_LEASE_SECONDS <= lease_seconds <= MAX_LEASE_SECONDS:
        raise ValidationFailed(
            f"lease_seconds must be between {MIN_LEASE_SECONDS} and {MAX_LEASE_SECONDS}"
        )
    with ctx.write() as conn:
        now_dt = utcnow()
        now = to_text(now_dt)
        expires = to_text(now_dt + timedelta(seconds=lease_seconds))
        cur = conn.execute(
            "UPDATE review_task SET status = 'claimed', claimed_by = ?, claimed_at = ?,"
            " lease_expires_at = ?, claim_count = claim_count + 1, row_version = row_version + 1"
            " WHERE id = ? AND engagement_id = ? AND (status = 'open' OR (status = 'claimed'"
            " AND (lease_expires_at <= ? OR claimed_by = ?)))",
            (ctx.actor.id, now, expires, task_id, eng.id, now, ctx.actor.id),
        )
        if cur.rowcount != 1:
            row = _load(ctx, eng.id, task_id)
            if row["status"] in ("done", "cancelled"):
                raise InvalidTransition(f"task is {row['status']}; it cannot be claimed")
            _labels(conn, [row])
            raise Conflict(
                "task is claimed by another actor",
                claimed_by=_actor_label_cache.get(row["claimed_by"], "unknown"),
                lease_expires_at=row["lease_expires_at"],
            )
        ctx.audit(
            action="task.claim",
            subject_type="review_task",
            subject_id=task_id,
            engagement_id=eng.id,
            detail={"lease_expires_at": expires, "lease_seconds": lease_seconds},
        )
    return get_task(ctx, eng.id, task_id)


def release(
    ctx: ServiceContext, engagement_id: str, task_id: str, note: str = ""
) -> dict[str, Any]:
    """The holder gives the task back (open again). A note is appended to the task."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.CLAIM_TASK,
        action="task.release",
        subject_type="review_task",
        subject_id=task_id,
        engagement_id=eng.id,
    )
    note = ctx.scrub(note.strip())[:2000]
    with ctx.write() as conn:
        cur = conn.execute(
            "UPDATE review_task SET status = 'open', claimed_by = NULL, lease_expires_at = NULL,"
            " note = CASE WHEN ? = '' THEN note WHEN note = '' THEN ? ELSE note || char(10) || ?"
            " END, row_version = row_version + 1"
            " WHERE id = ? AND engagement_id = ? AND status = 'claimed' AND claimed_by = ?",
            (note, note, note, task_id, eng.id, ctx.actor.id),
        )
        if cur.rowcount != 1:
            row = _load(ctx, eng.id, task_id)
            if row["status"] != "claimed":
                raise InvalidTransition(f"task is {row['status']}, not claimed")
            raise Conflict("only the current holder can release this task")
        ctx.audit(
            action="task.release",
            subject_type="review_task",
            subject_id=task_id,
            engagement_id=eng.id,
            detail={"note": bool(note)},
        )
    return get_task(ctx, eng.id, task_id)


def close(
    ctx: ServiceContext, engagement_id: str, task_id: str, status: str, note: str = ""
) -> dict[str, Any]:
    """Human closes a task as 'done' or 'cancelled' (a claim held by someone else is ended)."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT,
        action=f"task.{status}",
        subject_type="review_task",
        subject_id=task_id,
        engagement_id=eng.id,
    )
    if status not in ("done", "cancelled"):
        raise ValidationFailed("status must be 'done' or 'cancelled'")
    if status == "cancelled" and not note.strip():
        raise ValidationFailed("cancelling a task requires a note")
    row = _load(ctx, eng.id, task_id)
    if row["status"] in ("done", "cancelled"):
        raise InvalidTransition(f"task is already {row['status']}")
    with ctx.write():
        close_for_subject_row(ctx, row, status, ctx.scrub(note.strip()))
        ctx.audit(
            action=f"task.{status}",
            subject_type="review_task",
            subject_id=task_id,
            engagement_id=eng.id,
            detail={"previous_holder": row["claimed_by"]},
        )
    return get_task(ctx, eng.id, task_id)


def close_for_subject_row(ctx: ServiceContext, row: sqlite3.Row, status: str, note: str) -> None:
    cur = ctx.conn.execute(
        "UPDATE review_task SET status = ?, claimed_by = NULL, lease_expires_at = NULL,"
        " closed_at = ?, closed_by = ?, note = CASE WHEN ? = '' THEN note WHEN note = '' THEN ?"
        " ELSE note || char(10) || ? END, row_version = row_version + 1"
        " WHERE id = ? AND row_version = ?",
        (status, now_text(), ctx.actor.id, note, note, note, row["id"], row["row_version"]),
    )
    if cur.rowcount != 1:
        raise Conflict("task changed concurrently; reload and retry")
