"""Confirmed findings after the first report: was it fixed, or did somebody accept the risk?

Nothing here edits a finding. A retest is a new attempt on the check that showed the problem, so
the first result stands unchanged beside it. "Not observed" needs a retest that a person accepted.
"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.domain.clock import now_text, utcnow
from rtic.domain.enums import Permission
from rtic.domain.ids import new_id
from rtic.errors import InvalidTransition, NotFound, ValidationFailed

MAX_DAYS = 366  # a decision that never comes back is not a decision

# The worst place decides the state of the finding.
STATES = {
    "still_there": "Still there",
    "inconclusive": "Retest inconclusive",
    "not_retested": "Not retested",
    "to_review": "Not observed, to review",
    "not_observed": "Not observed in the retest",
}
_ORDER = list(STATES)
_ATTEMPT = ("id", "outcome", "performed_at", "summary", "conditions", "not_tried")


class RiskInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    owner: str = Field(min_length=1, max_length=200, description="Who accepts the risk.")
    reason: str = Field(min_length=1, max_length=5000)
    until: date


def _today() -> date:
    return utcnow().date()


def _place_state(retest: dict[str, Any] | None, review: str) -> str:
    if retest is None or review == "rejected":
        return "not_retested"
    if retest["outcome"] == "issue_observed":
        return "still_there"
    if retest["outcome"] != "no_issue_observed":
        return "inconclusive"
    return "not_observed" if review == "accepted" else "to_review"


def _places(ctx: ServiceContext, eid: str) -> dict[str, list[dict[str, Any]]]:
    """By finding: each check that showed it, with its first result and the latest retest."""
    linked = ctx.conn.execute(
        "SELECT l.finding_id, a.obligation_id, max(a.rowid) AS at FROM finding_link l"
        " JOIN finding f ON f.id = l.finding_id JOIN attempt a ON a.id = l.target_id"
        " WHERE l.engagement_id = ? AND l.link_type = 'derived_from_attempt'"
        " AND f.status = 'confirmed' GROUP BY 1, 2 ORDER BY 1, 3",
        (eid,),
    ).fetchall()
    checks: dict[str, dict[str, Any]] = {}
    out: dict[str, list[dict[str, Any]]] = {}
    for row in linked:
        oid = row["obligation_id"]
        ob = checks.setdefault(oid, obl.load_obligation(ctx, eid, oid))
        later = ctx.conn.execute(
            "SELECT * FROM attempt WHERE obligation_id = ? AND status = 'recorded'"
            " AND is_retest = 1 AND rowid > ? ORDER BY rowid DESC",
            (oid, row["at"]),
        ).fetchall()
        first = ctx.conn.execute("SELECT * FROM attempt WHERE rowid = ?", (row["at"],)).fetchone()
        last = {k: later[0][k] for k in _ATTEMPT} if later else None
        # The review belongs to the deciding attempt, and that is always the latest one.
        review = ob["review"] if last and ob["deciding_attempt_id"] == last["id"] else ""
        out.setdefault(row["finding_id"], []).append(
            {
                "obligation_id": oid,
                **{k: ob[k] for k in ("control_id", "control_title", "subject_label")},
                **{k: ob[k] for k in ("freshness", "execution", "row_version")},
                "original": {k: first[k] for k in _ATTEMPT},
                "retest": {**last, "review": review} if last else None,
                "retests": len(later),
                "state": _place_state(last, review),
            }
        )
    return out


def _risks(ctx: ServiceContext, eid: str) -> dict[str, dict[str, Any]]:
    today = _today().isoformat()
    return {
        r["finding_id"]: {
            **{k: r[k] for k in ("id", "owner", "reason", "until", "created_at")},
            "created_by": f"{r['kind']}:{r['name']}",
            "active": r["until"] >= today,
        }
        for r in ctx.conn.execute(
            "SELECT r.*, a.kind, a.name FROM risk_acceptance r JOIN actor a ON a.id = r.created_by"
            " WHERE r.engagement_id = ? AND r.ended_at IS NULL",
            (eid,),
        )
    }


def after_report(ctx: ServiceContext, eid: str) -> dict[str, dict[str, Any]]:
    """State, places and accepted risk of every confirmed finding, by ID (no permission check)."""
    places, risks = _places(ctx, eid), _risks(ctx, eid)
    out = {}
    for (fid,) in ctx.conn.execute(
        "SELECT id FROM finding WHERE engagement_id = ? AND status = 'confirmed'", (eid,)
    ):
        of = places.get(fid, [])
        states = [p["state"] for p in of] or ["not_retested"]
        state = min(states, key=_ORDER.index)
        out[fid] = {
            "state": state,
            "label": STATES[state],
            "places": of,
            "risk": risks.get(fid),
        }
    return out


def ended_risks(known: dict[str, dict[str, Any]]) -> list[str]:
    """Findings that somebody must decide on again: the day has passed and it is not gone."""
    return [
        fid
        for fid, f in known.items()
        if f["risk"] and not f["risk"]["active"] and f["state"] != "not_observed"
    ]


def list_retests(ctx: ServiceContext, engagement_id: str) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="finding.retests", subject_type="finding", engagement_id=eng.id
    )
    known = after_report(ctx, eng.id)
    items = [{**f, **known[f["id"]]} for f in obl.list_findings(ctx, eng.id) if f["id"] in known]
    severity = ("critical", "high", "medium", "low", None, "informational")
    items.sort(key=lambda f: (_ORDER.index(f["state"]), severity.index(f["severity"])))
    return {
        "items": items,
        "counts": {s: sum(1 for f in items if f["state"] == s) for s in STATES},
        "risk_accepted": sum(1 for f in items if f["risk"] and f["risk"]["active"]),
        "risk_ended": len(ended_risks(known)),
        "states": [*STATES.items()],  # in this order
    }


def get_finding(ctx: ServiceContext, engagement_id: str, finding_id: str) -> dict[str, Any]:
    """One finding with what happened to it since."""
    f = obl.get_finding(ctx, engagement_id, finding_id)
    since = after_report(ctx, f["engagement_id"]).get(finding_id)
    return {**f, "since": since}


def _confirmed(ctx: ServiceContext, engagement_id: str, finding_id: str, action: str) -> str:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action=action,
        subject_type="finding",
        subject_id=finding_id,
        engagement_id=eng.id,
    )
    row = ctx.conn.execute(
        "SELECT status FROM finding WHERE id = ? AND engagement_id = ?", (finding_id, eng.id)
    ).fetchone()
    if row is None:
        raise NotFound("finding not found")
    if row[0] != "confirmed":
        raise InvalidTransition("only the risk of a confirmed finding can be accepted")
    return eng.id


def _end(ctx: ServiceContext, finding_id: str, note: str) -> int:
    return ctx.conn.execute(
        "UPDATE risk_acceptance SET ended_at = ?, ended_by = ?, end_note = ?"
        " WHERE finding_id = ? AND ended_at IS NULL",
        (now_text(), ctx.actor.id, note, finding_id),
    ).rowcount


def accept_risk(
    ctx: ServiceContext, engagement_id: str, finding_id: str, cmd: RiskInput
) -> dict[str, Any]:
    """Record who accepts the risk, why and until when. The finding stays confirmed."""
    eid = _confirmed(ctx, engagement_id, finding_id, "finding.accept_risk")
    if not timedelta(1) <= cmd.until - _today() <= timedelta(MAX_DAYS):
        raise ValidationFailed(f"the end must be a day from tomorrow to {MAX_DAYS} days ahead")
    with ctx.write() as conn:
        _end(ctx, finding_id, "replaced by a new acceptance")
        conn.execute(
            "INSERT INTO risk_acceptance(id, engagement_id, finding_id, owner, reason, until,"
            " created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                *(new_id("rsk"), eid, finding_id, ctx.scrub(cmd.owner)[:200]),
                *(ctx.scrub(cmd.reason), cmd.until.isoformat(), now_text(), ctx.actor.id),
            ),
        )
        ctx.audit(
            action="finding.accept_risk",
            subject_type="finding",
            subject_id=finding_id,
            engagement_id=eid,
            detail={"until": cmd.until.isoformat()},
        )
    return get_finding(ctx, eid, finding_id)


def end_risk(ctx: ServiceContext, engagement_id: str, finding_id: str, note: str) -> dict[str, Any]:
    """The risk is no longer accepted. The record of it stays."""
    eid = _confirmed(ctx, engagement_id, finding_id, "finding.end_risk")
    note = ctx.scrub(note.strip())[:5000]
    if not note:
        raise ValidationFailed("say why the risk is no longer accepted")
    with ctx.write():
        if not _end(ctx, finding_id, note):
            raise InvalidTransition("no accepted risk is recorded for this finding")
        ctx.audit(
            action="finding.end_risk",
            subject_type="finding",
            subject_id=finding_id,
            engagement_id=eid,
        )
    return get_finding(ctx, eid, finding_id)
