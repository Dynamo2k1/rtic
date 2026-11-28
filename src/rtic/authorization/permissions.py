"""Actor permission policy (ADR-0005). A hard-coded rule, deliberately not configuration."""

from __future__ import annotations

from rtic.domain.enums import ActorKind, Permission
from rtic.domain.models import Actor
from rtic.errors import PermissionDenied

AGENT_PERMISSIONS: frozenset[Permission] = frozenset(
    {Permission.VIEW, Permission.DRAFT, Permission.CLAIM_TASK}
)
HUMAN_PERMISSIONS: frozenset[Permission] = frozenset(Permission)


def permissions_for(actor: Actor) -> frozenset[Permission]:
    if actor.kind is ActorKind.HUMAN:
        return HUMAN_PERMISSIONS
    return AGENT_PERMISSIONS


def has_permission(actor: Actor, permission: Permission) -> bool:
    return permission in permissions_for(actor)


def require(actor: Actor, permission: Permission) -> None:
    if not has_permission(actor, permission):
        raise PermissionDenied(
            f"actor {actor.label} lacks permission '{permission.value}'",
            actor=actor.label,
            permission=permission.value,
        )
