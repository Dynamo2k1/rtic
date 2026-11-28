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
