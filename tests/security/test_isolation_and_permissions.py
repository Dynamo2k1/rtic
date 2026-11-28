"""Security regression tests: cross-engagement access, unauthorized approval, agent limits."""

from __future__ import annotations

import sqlite3
import sys

import pytest

import helpers
from rtic.application import engagements as eng_svc
from rtic.application import scope as scope_svc
from rtic.application.audit import list_events
from rtic.application.context import ServiceContext
from rtic.domain.enums import Decision, EngagementStatus, Permission
from rtic.domain.models import Engagement
from rtic.errors import NotFound, PermissionDenied
from rtic.storage.paths import WorkspacePaths


def _two_engagements() -> tuple[WorkspacePaths, ServiceContext, Engagement, Engagement]:
    paths = helpers.workspace()
    c = helpers.ctx(paths)
    a = helpers.engagement(c, name="A")
    b = helpers.engagement(c, name="B")
    helpers.approved_scope(c, a, includes=("a.example.test",), excludes=())
    helpers.approved_scope(c, b, includes=("b.example.test",), excludes=())
    return paths, c, a, b


def test_scope_of_one_engagement_never_authorizes_another() -> None:
    _, c, a, b = _two_engagements()
    assert scope_svc.classify(c, a.id, "a.example.test").decision is Decision.ALLOW
    assert scope_svc.classify(c, a.id, "b.example.test").decision is Decision.DENY
    assert scope_svc.classify(c, b.id, "a.example.test").decision is Decision.DENY


def test_cross_engagement_version_lookup_is_not_found() -> None:
    _, c, a, b = _two_engagements()
    va = scope_svc.get_version(c, a.id, "active")
    with pytest.raises(NotFound):
        scope_svc.get_version(c, b.id, va.id)


def test_cross_engagement_rule_removal_rejected() -> None:
    _, c, a, b = _two_engagements()
    scope_svc.create_draft(c, a.id)
    scope_svc.create_draft(c, b.id)
    rule_a = scope_svc.get_version(c, a.id, "draft").rules[0]
    with pytest.raises(NotFound):
        scope_svc.remove_rule(c, b.id, rule_a.id)
    assert len(scope_svc.get_version(c, a.id, "draft").rules) == 1


def test_db_rejects_rule_linking_across_engagements() -> None:
    _, c, a, b = _two_engagements()
    draft_b = scope_svc.create_draft(c, b.id)
    with pytest.raises(sqlite3.IntegrityError):
        c.conn.execute(
            "INSERT INTO scope_rule(id, engagement_id, scope_version_id, effect, kind, value_raw,"
            " value_norm, rule_key, position, created_at, created_by)"
            " VALUES ('scr_01JDX9W3K8Q4V7T2M5N6P8R0SA', ?, ?, 'include', 'host', 'x.test',"
            " 'x.test', 'k', 99, 'now', ?)",
            (a.id, draft_b.id, c.actor.id),
        )


def test_restricted_context_cannot_see_other_engagements() -> None:
    paths, _c, a, b = _two_engagements()
    restricted = helpers.ctx(paths, "agent:claude-code", allowed_engagements=frozenset({a.id}))
    assert [e.id for e in eng_svc.list_engagements(restricted)] == [a.id]
    with pytest.raises(NotFound):
        eng_svc.get_engagement(restricted, b.id)
    with pytest.raises(NotFound):
        scope_svc.classify(restricted, b.id, "b.example.test")


def test_agent_cannot_approve_even_if_listed_by_db_tampering() -> None:
    paths = helpers.workspace()
    human = helpers.ctx(paths)
    eng = helpers.engagement(human)
    agent = helpers.ctx(paths, "agent:claude-code")
    # The DB trigger refuses agent approvers outright.
    with pytest.raises(sqlite3.IntegrityError, match="human"):
        agent.conn.execute(
            "INSERT INTO engagement_approver VALUES (?, ?, 'now', ?)",
            (eng.id, agent.actor.id, agent.actor.id),
        )
    scope_svc.create_draft(human, eng.id, scope_svc.DraftFields(source_ref="doc"))
    scope_svc.add_rule(human, eng.id, scope_svc.AddRule(effect="include", value="x.example.test"))  # type: ignore[arg-type]
    draft = scope_svc.get_version(agent, eng.id, "draft")
    with pytest.raises(PermissionDenied):
        scope_svc.approve(agent, eng.id, draft.id, draft.row_version)
    assert scope_svc.get_version(human, eng.id, "draft").status.value == "draft"
    denied = [e for e in list_events(human, eng.id, limit=1000) if e.outcome == "denied"]
    assert denied and denied[-1].action == "scope.approve"
    assert denied[-1].actor_id == agent.actor.id


@pytest.mark.parametrize(
    "call",
    [
        lambda c, e: eng_svc.create_program(c, eng_svc.CreateProgram(name="x")),
        lambda c, e: scope_svc.create_draft(c, e.id),
        lambda c, e: scope_svc.add_rule(
            c, e.id, scope_svc.AddRule(effect="include", value="z.example.test")
        ),
        lambda c, e: scope_svc.withdraw_draft(c, e.id),
        lambda c, e: eng_svc.add_approver(c, e.id, "human:mallory"),
        lambda c, e: eng_svc.set_status(c, e.id, EngagementStatus.CLOSED, e.row_version),
    ],
)
def test_agent_mutations_are_denied_and_audited(call: object) -> None:
    paths = helpers.workspace()
    human = helpers.ctx(paths)
    eng = helpers.engagement(human)
    scope_svc.create_draft(human, eng.id)
    agent = helpers.ctx(paths, "agent:gemini-cli")
    with pytest.raises(PermissionDenied):
        call(agent, eng)  # type: ignore[operator]
    denied = human.conn.execute(
        "SELECT count(*) FROM audit_event WHERE actor_id = ? AND outcome = 'denied'",
        (agent.actor.id,),
    ).fetchone()[0]
    assert denied == 1
    assert eng_svc.get_engagement(human, eng.id).row_version == eng.row_version


def test_agent_can_read_and_classify() -> None:
    paths = helpers.workspace()
    human = helpers.ctx(paths)
    eng = helpers.engagement(human)
    helpers.approved_scope(human, eng)
    agent = helpers.ctx(paths, "agent:codex")
    assert scope_svc.classify(agent, eng.id, "app.example.test").decision is Decision.ALLOW
    assert scope_svc.get_version(agent, eng.id, "active").version_no == 1


def test_non_designated_human_cannot_approve() -> None:
    paths = helpers.workspace()
    alice = helpers.ctx(paths, "human:alice")
    eng = helpers.engagement(alice)
    scope_svc.create_draft(alice, eng.id, scope_svc.DraftFields(source_ref="doc"))
    scope_svc.add_rule(alice, eng.id, scope_svc.AddRule(effect="include", value="x.example.test"))  # type: ignore[arg-type]
    bob = helpers.ctx(paths, "human:bob")
    draft = scope_svc.get_version(bob, eng.id, "draft")
    with pytest.raises(PermissionDenied, match="designated approver"):
        scope_svc.approve(bob, eng.id, draft.id, draft.row_version)
    with pytest.raises(PermissionDenied):
        eng_svc.add_approver(bob, eng.id, "human:bob")
    eng_svc.add_approver(alice, eng.id, "human:bob")
    bob2 = helpers.ctx(paths, "human:bob")
    assert scope_svc.approve(bob2, eng.id, draft.id, draft.row_version).status.value == "approved"


def test_permission_policy_is_fixed() -> None:
    from rtic.authorization.permissions import AGENT_PERMISSIONS

    assert {Permission.VIEW, Permission.DRAFT, Permission.CLAIM_TASK} == AGENT_PERMISSIONS


def test_runtime_imports_no_network_clients() -> None:
    import rtic.application.engagements
    import rtic.application.scope
    import rtic.application.workspace
    import rtic.interfaces.cli.main

    forbidden = {"requests", "httpx", "aiohttp", "urllib3", "http.client", "urllib.request"}
    loaded = forbidden & set(sys.modules)
    # pytest/hypothesis may import some of these; check that rtic modules do not reference them.
    import pathlib

    src = pathlib.Path(rtic.application.scope.__file__).parents[1]
    offenders = []
    for py in src.rglob("*.py"):
        text = py.read_text()
        for mod in forbidden:
            if f"import {mod}" in text or f"from {mod}" in text:
                offenders.append((py.name, mod))
    assert offenders == [], offenders
    del loaded
