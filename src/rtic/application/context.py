"""Service context: one open workspace, one resolved actor, one request id.

Transports build a context from *trusted local configuration* (CLI flags or env, MCP launch
arguments) and pass it to the services. Request bodies can never change the actor.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from rtic.authorization.permissions import AGENT_GRANTABLE, has_permission
from rtic.domain.clock import now_text
from rtic.domain.enums import ActorKind, Permission
from rtic.domain.ids import new_id
from rtic.domain.models import Actor, Engagement, Workspace
from rtic.errors import NotFound, PermissionDenied, ValidationFailed, WorkspaceError
from rtic.storage import migrate as migrations
from rtic.storage import repositories as repo
from rtic.storage.db import connect, transaction
from rtic.storage.paths import WorkspacePaths

ACTOR_RE = re.compile(r"^(?P<kind>human|agent):(?P<name>[A-Za-z0-9][A-Za-z0-9._@-]{0,63})$")


def parse_actor_label(label: str) -> tuple[ActorKind, str]:
    m = ACTOR_RE.match(label.strip())
    if not m:
        raise ValidationFailed(
            "actor must look like 'human:<name>' or 'agent:<client>' "
            "(name: letters, digits, '.', '_', '@', '-'; max 64)",
            actor=label[:80],
        )
    return ActorKind(m.group("kind")), m.group("name")


@dataclass
class ServiceContext:
    conn: sqlite3.Connection
    workspace: Workspace
    actor: Actor
    paths: WorkspacePaths
    request_id: str = field(default_factory=lambda: new_id("req"))
    # None = every engagement in the workspace. MCP launches may restrict this set.
    allowed_engagements: frozenset[str] | None = None
    # Extra permissions an operator granted this agent at launch (subset of AGENT_GRANTABLE).
    grants: frozenset[Permission] = frozenset()
    # The human operator who launched an agent client; designated approver of what it creates.
    operator: Actor | None = None

    # ------------------------------------------------------------- audit + guards

    def audit(
        self,
        *,
        action: str,
        subject_type: str,
        subject_id: str | None,
        engagement_id: str | None,
        outcome: str = "success",
        detail: dict[str, Any] | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO audit_event(id, workspace_id, engagement_id, actor_id, action,"
            " subject_type, subject_id, outcome, detail, request_id, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                new_id("aud"),
                self.workspace.id,
                engagement_id,
                self.actor.id,
                action,
                subject_type,
                subject_id,
                outcome,
                json.dumps(detail or {}, sort_keys=True, separators=(",", ":")),
                self.request_id,
                now_text(),
            ),
        )

    def deny(
        self,
        message: str,
        *,
        action: str,
        subject_type: str,
        subject_id: str | None,
        engagement_id: str | None,
        **details: Any,
    ) -> PermissionDenied:
        """Record a denial in its own committed transaction and return the error to raise."""
        if self.conn.in_transaction:
            self.conn.execute("ROLLBACK")
        with transaction(self.conn):
            self.audit(
                action=action,
                subject_type=subject_type,
                subject_id=subject_id,
                engagement_id=engagement_id if self._engagement_exists(engagement_id) else None,
                outcome="denied",
                detail={"reason": message, **details},
            )
        return PermissionDenied(message, **details)

    def _engagement_exists(self, engagement_id: str | None) -> bool:
        if engagement_id is None:
            return False
        return repo.get_engagement(self.conn, engagement_id) is not None

    def require(
        self,
        permission: Permission,
        *,
        action: str,
        subject_type: str,
        subject_id: str | None = None,
        engagement_id: str | None = None,
    ) -> None:
        if not has_permission(self.actor, permission) and permission not in self.grants:
            raise self.deny(
                f"actor {self.actor.label} lacks permission '{permission.value}'",
                action=action,
                subject_type=subject_type,
                subject_id=subject_id,
                engagement_id=engagement_id,
                permission=permission.value,
            )

    def engagement(self, engagement_id: str) -> Engagement:
        """Load an engagement the actor may access. Unknown and forbidden look identical."""
        if self.allowed_engagements is not None and engagement_id not in self.allowed_engagements:
            raise NotFound("engagement not found", engagement_id=engagement_id[:64])
        eng = repo.get_engagement(self.conn, engagement_id)
        if eng is None:
            raise NotFound("engagement not found", engagement_id=engagement_id[:64])
        return eng

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with transaction(self.conn) as conn:
            yield conn

    def close(self) -> None:
        self.conn.close()


def ensure_actor(conn: sqlite3.Connection, workspace: Workspace, label: str) -> Actor:
    kind, name = parse_actor_label(label)
    found = repo.find_actor(conn, kind, name)
    if found:
        return found
    actor_id = new_id("act")
    with transaction(conn):
        conn.execute(
            "INSERT INTO actor(id, workspace_id, kind, name, created_at)"
            " VALUES (?, ?, ?, ?, ?) ON CONFLICT(workspace_id, kind, name) DO NOTHING",
            (actor_id, workspace.id, kind.value, name, now_text()),
        )
    found = repo.find_actor(conn, kind, name)
    if found is None:  # pragma: no cover - defensive
        raise WorkspaceError("failed to register actor")
    return found


def open_context(
    paths: WorkspacePaths,
    actor_label: str,
    *,
    allowed_engagements: frozenset[str] | None = None,
    grants: frozenset[Permission] = frozenset(),
    operator: str | None = None,
) -> ServiceContext:
    if not grants <= AGENT_GRANTABLE:
        raise ValidationFailed(
            "only setup and import can be granted to an agent",
            requested=sorted(p.value for p in grants - AGENT_GRANTABLE),
        )
    if operator is not None and parse_actor_label(operator)[0] is not ActorKind.HUMAN:
        raise ValidationFailed("the operator must be a 'human:<name>' actor")
    if not paths.db.exists():
        raise WorkspaceError(
            f"workspace '{paths.name}' is not initialized; run: rtic init --workspace {paths.name}",
            workspace=paths.name,
        )
    conn = connect(paths.db)
    try:
        pending = migrations.verify(conn)
        if pending:
            raise WorkspaceError(
                f"workspace schema is out of date ({len(pending)} pending migration(s));"
                " run: rtic migrate",
                workspace=paths.name,
            )
        ws = repo.get_workspace(conn)
        if ws is None:
            raise WorkspaceError("workspace database has no workspace record", workspace=paths.name)
        actor = ensure_actor(conn, ws, actor_label)
        operator_actor = (
            ensure_actor(conn, ws, operator)
            if operator is not None and actor.kind is ActorKind.AGENT
            else None
        )
    except BaseException:
        conn.close()
        raise
    return ServiceContext(
        conn=conn,
        workspace=ws,
        actor=actor,
        paths=paths,
        allowed_engagements=allowed_engagements,
        grants=grants if actor.kind is ActorKind.AGENT else frozenset(),
        operator=operator_actor,
    )
