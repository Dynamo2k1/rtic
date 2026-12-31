"""Attributable draft contributions and their human decisions (spec §5.6, §10, §11).

Agents (and humans) may propose observations, review notes and obligations. A proposal never changes
assessment state. Only a human with the review permission can accept it, and acceptance of an
obligation proposal is what creates the obligation.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from rtic.application.context import ServiceContext
from rtic.application.obligations import CreateContext, create_context
from rtic.domain.clock import now_text
from rtic.domain.enums import ActorKind, Permission, ScopeStatus
from rtic.domain.ids import is_id, new_id
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed
from rtic.evidence.redaction import Redactor, load_or_create_key
from rtic.storage import repositories as repo

_SUBJECT_TABLES = {
    "ast": "asset",
    "ifc": "interface",
    "ent": "entity",
    "opr": "operation",
    "prm": "parameter",
    "evd": "evidence_artifact",
    "src": "source_record",
    "obl": "assessment_obligation",
    "fnd": "finding",
    "att": "attempt",
}

# Subjects a control can assess, by id prefix.
_ASSESSED = {"opr": "operation", "ifc": "interface", "ent": "entity"}


class ProposalInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Literal["observation", "review_note", "obligation"]
    subject_id: str | None = Field(default=None, max_length=64)
    text: str = Field(min_length=1, max_length=4000)
    confidence: Literal["low", "medium", "high"] | None = None
    payload: dict[str, str] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    client_key: str | None = Field(default=None, min_length=1, max_length=100)


def subject_exists(ctx: ServiceContext, eid: str, subject_id: str) -> bool:
    prefix = subject_id.split("_", 1)[0]
    table = _SUBJECT_TABLES.get(prefix)
    if table is None or not is_id(subject_id):
        return False
    return (
        ctx.conn.execute(
            f"SELECT 1 FROM {table} WHERE id = ? AND engagement_id = ?",  # noqa: S608
            (subject_id, eid),
        ).fetchone()
        is not None
    )


def _row(ctx: ServiceContext, eid: str, pid: str) -> dict[str, Any]:
    row = ctx.conn.execute(
        "SELECT * FROM proposal WHERE id = ? AND engagement_id = ?", (pid, eid)
    ).fetchone()
    if row is None:
        raise NotFound("proposal not found")
    out = dict(row)
    out["payload"] = json.loads(out["payload"])
    out["evidence_ids"] = json.loads(out["evidence_ids"])
    return out


def create_proposal(ctx: ServiceContext, engagement_id: str, p: ProposalInput) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.DRAFT, action=f"proposal.{p.kind}", subject_type="proposal", engagement_id=eng.id
    )
    if p.client_key:
        existing = ctx.conn.execute(
            "SELECT id FROM proposal WHERE engagement_id = ? AND created_by = ? AND client_key = ?",
            (eng.id, ctx.actor.id, p.client_key),
        ).fetchone()
        if existing:
            return {**_row(ctx, eng.id, existing["id"]), "duplicate": True}
    if p.subject_id is not None and not subject_exists(ctx, eng.id, p.subject_id):
        raise NotFound("subject not found in this engagement", subject_id=p.subject_id[:64])
    if p.kind != "obligation" and p.subject_id is None:
        raise ValidationFailed("observations and review notes need a subject_id")
    for evd in p.evidence_ids:
        if not subject_exists(ctx, eng.id, evd) or not evd.startswith("evd_"):
            raise NotFound("evidence not found in this engagement", evidence_id=evd[:64])
    known = {"control_id", "pack", "context"} if p.kind == "obligation" else set()
    if unknown := p.payload.keys() - known:
        # Not echoed: the point is that nobody knows what they hold.
        raise ValidationFailed(f"unknown payload fields: {len(unknown)}", allowed=sorted(known))
    payload = dict(p.payload)
    if p.kind == "obligation":
        _validate_obligation_payload(ctx, eng.id, p.subject_id, payload)
    r = Redactor(load_or_create_key(ctx.paths.root))
    text = r.scrub_unparsed(p.text)
    pid = new_id("prp")
    source = "ai_suggestion" if ctx.actor.kind is ActorKind.AGENT else "operator"
    try:
        with ctx.write() as conn:
            conn.execute(
                "INSERT INTO proposal(id, engagement_id, kind, subject_id, text, confidence,"
                " payload, evidence_ids, source, client_key, created_at, created_by)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    pid,
                    eng.id,
                    p.kind,
                    p.subject_id,
                    text,
                    p.confidence,
                    json.dumps(payload, sort_keys=True),
                    json.dumps(sorted(set(p.evidence_ids))),
                    source,
                    p.client_key,
                    now_text(),
                    ctx.actor.id,
                ),
            )
            ctx.audit(
                action=f"proposal.{p.kind}",
                subject_type="proposal",
                subject_id=pid,
                engagement_id=eng.id,
                detail={"subject_id": p.subject_id, "source": source, "redactions": r.summary()},
            )
    except sqlite3.IntegrityError as exc:
        raise Conflict("duplicate client_key for this actor") from exc
    return _row(ctx, eng.id, pid)


def _validate_obligation_payload(
    ctx: ServiceContext, eid: str, subject_id: str | None, payload: dict[str, str]
) -> None:
    subject_type = _ASSESSED.get((subject_id or "").split("_", 1)[0])
    if subject_type is None:
        raise ValidationFailed(
            "obligation proposals need an operation, interface or entity subject_id"
        )
    control = payload.get("control_id", "")
    context = payload.get("context", "default")
    pack = payload.get("pack")
    rows = ctx.conn.execute(  # constant SQL fragments only; values are bound
        "SELECT t.id, t.subject_type, p.pack_id, p.version FROM control_template t"  # noqa: S608
        " JOIN control_pack p ON p.id = t.pack_row_id WHERE t.control_id = ?"
        + (" AND (p.pack_id = ? OR p.pack_id || '@' || p.version = ?)" if pack else ""),
        (control, pack, pack) if pack else (control,),
    ).fetchall()
    if not rows:
        raise NotFound("control not found in installed packs", control_id=control[:100])
    best = max(rows, key=lambda r: tuple(int(x) for x in r["version"].split(".")))
    if best["subject_type"] != subject_type:
        raise ValidationFailed(
            f"control {control[:100]} assesses an {best['subject_type']}, not an {subject_type}"
        )
    payload["template_id"] = best["id"]
    payload["pack"] = f"{best['pack_id']}@{best['version']}"
    payload["context"] = context
    # "default" is created on first use, exactly as plan generation does.
    if (
        context != "default"
        and ctx.conn.execute(
            "SELECT 1 FROM assessment_context WHERE engagement_id = ? AND label = ?", (eid, context)
        ).fetchone()
        is None
    ):
        raise NotFound("assessment context not found", context=context[:100])


def list_proposals(
    ctx: ServiceContext,
    engagement_id: str,
    *,
    status: str | None = "open",
    kind: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="proposal.list", subject_type="proposal", engagement_id=eng.id
    )
    clauses, params = ["engagement_id = ?"], [eng.id]
    if status:
        clauses.append("status = ?")
        params.append(status)
    if kind:
        clauses.append("kind = ?")
        params.append(kind)
    where = " AND ".join(clauses)  # constant fragments; values are bound parameters
    rows = ctx.conn.execute(
        "SELECT id FROM proposal WHERE " + where + " ORDER BY id LIMIT ?",  # noqa: S608
        (*params, max(1, min(limit, 500))),
    ).fetchall()
    return [_row(ctx, eng.id, r["id"]) for r in rows]


def decide_proposal(
    ctx: ServiceContext, engagement_id: str, proposal_id: str, accept: bool, note: str = ""
) -> dict[str, Any]:
    """Human decision. Accepting an obligation proposal creates the obligation.

    The created obligation starts with applicability 'unknown'.
    """
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="proposal.decide",
        subject_type="proposal",
        subject_id=proposal_id,
        engagement_id=eng.id,
    )
    p = _row(ctx, eng.id, proposal_id)
    if p["status"] != "open":
        raise InvalidTransition(f"proposal is already {p['status']}")
    if not accept and not note.strip():
        raise ValidationFailed("rejecting a proposal requires a note")
    result_id: str | None = None
    stamp = now_text()
    with ctx.write() as conn:
        if accept and p["kind"] == "obligation":
            result_id = _create_proposed_obligation(ctx, eng.id, p, stamp)
        cur = conn.execute(
            "UPDATE proposal SET status = ?, decided_at = ?, decided_by = ?, decision_note = ?,"
            " result_id = ? WHERE id = ? AND status = 'open'",
            (
                "accepted" if accept else "rejected",
                stamp,
                ctx.actor.id,
                ctx.scrub(note.strip())[:2000],
                result_id,
                p["id"],
            ),
        )
        if cur.rowcount != 1:
            raise Conflict("proposal was decided concurrently")
        ctx.audit(
            action="proposal.decide",
            subject_type="proposal",
            subject_id=p["id"],
            engagement_id=eng.id,
            detail={"accepted": accept, "kind": p["kind"], "result_id": result_id},
        )
    return _row(ctx, eng.id, p["id"])


def _create_proposed_obligation(
    ctx: ServiceContext, eid: str, p: dict[str, Any], stamp: str
) -> str:
    payload = p["payload"]
    scope = repo.get_scope_by_status(ctx.conn, eid, ScopeStatus.APPROVED)
    if scope is None:
        raise ValidationFailed("no approved scope: cannot create obligations")
    ctx_row = ctx.conn.execute(
        "SELECT id FROM assessment_context WHERE engagement_id = ? AND label = ?",
        (eid, payload["context"]),
    ).fetchone()
    if ctx_row is None:
        if payload["context"] != "default":
            raise NotFound("assessment context no longer exists")
        ctx_row = create_context(ctx, eid, CreateContext(label="default"))
    existing = ctx.conn.execute(
        "SELECT o.id FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
        " JOIN control_pack p ON p.id = t.pack_row_id"
        " JOIN control_template t2 ON t2.id = ? AND t2.control_id = t.control_id"
        " JOIN control_pack p2 ON p2.id = t2.pack_row_id AND p2.pack_id = p.pack_id"
        " WHERE o.engagement_id = ? AND o.subject_id = ? AND o.context_id = ?",
        (payload["template_id"], eid, p["subject_id"], ctx_row["id"]),
    ).fetchone()
    if existing:
        return str(existing["id"])
    oid = new_id("obl")
    rationale = f"proposed ({p['source']}): {p['text']}"[:2000]
    ctx.conn.execute(
        "INSERT INTO assessment_obligation(id, engagement_id, template_id, subject_type,"
        " subject_id, context_id, applicability, applicability_source, applicability_rationale,"
        " scope_version_id, created_at, created_by, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, 'unknown', 'human', ?, ?, ?, ?, ?)",
        (
            oid,
            eid,
            payload["template_id"],
            _ASSESSED[p["subject_id"].split("_", 1)[0]],
            p["subject_id"],
            ctx_row["id"],
            rationale,
            scope.id,
            stamp,
            ctx.actor.id,
            stamp,
        ),
    )
    ctx.conn.execute(
        "INSERT INTO obligation_event(engagement_id, obligation_id, dimension, from_value,"
        " to_value, reason, actor_id, created_at) VALUES (?, ?, 'applicability', NULL,"
        " 'unknown', ?, ?, ?)",
        (eid, oid, f"accepted proposal {p['id']}", ctx.actor.id, stamp),
    )
    return oid
