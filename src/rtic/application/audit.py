"""Read access to the append-only audit trail."""

from __future__ import annotations

from rtic.application.context import ServiceContext
from rtic.domain.enums import Permission
from rtic.domain.models import AuditEvent
from rtic.storage import repositories as repo

MAX_PAGE = 1000


def list_events(
    ctx: ServiceContext, engagement_id: str, *, after_seq: int = 0, limit: int = 100
) -> list[AuditEvent]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="audit.list", subject_type="audit_event", engagement_id=eng.id
    )
    return repo.list_audit(
        ctx.conn,
        engagement_id=eng.id,
        after_seq=max(0, after_seq),
        limit=max(1, min(limit, MAX_PAGE)),
    )


def pulse(ctx: ServiceContext, engagement_id: str) -> dict[str, object]:
    """Cheap change detector for live views: the newest successful event of the engagement.

    Every committed change (imports, attempts, reviews, proposals from AI clients, task claims)
    writes an audit event, so a different ``seq`` means something changed since the last look.
    """
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="audit.pulse", subject_type="audit_event", engagement_id=eng.id
    )
    row = ctx.conn.execute(
        "SELECT e.seq, e.action, e.subject_id, e.created_at, a.kind || ':' || a.name AS actor"
        " FROM audit_event e JOIN actor a ON a.id = e.actor_id"
        " WHERE e.engagement_id = ? AND e.outcome = 'success' ORDER BY e.seq DESC LIMIT 1",
        (eng.id,),
    ).fetchone()
    if row is None:
        return {"seq": 0, "latest": None}
    return {
        "seq": int(row["seq"]),
        "latest": {
            "action": row["action"],
            "subject_id": row["subject_id"],
            "created_at": row["created_at"],
            "actor": row["actor"],
        },
    }
