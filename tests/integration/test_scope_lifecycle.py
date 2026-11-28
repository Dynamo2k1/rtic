from __future__ import annotations

import sqlite3

import pytest

import helpers
from rtic.application import engagements as eng_svc
from rtic.application import scope as scope_svc
from rtic.application.audit import list_events
from rtic.domain.enums import Decision, EngagementStatus, ScopeStatus
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed


def test_full_scope_lifecycle_and_history() -> None:
    paths = helpers.workspace()
    c = helpers.ctx(paths)
    eng = helpers.engagement(c)
    assert eng.approvers == ("human:alice",)

    v1 = helpers.approved_scope(c, eng)
    assert v1.status is ScopeStatus.APPROVED and v1.version_no == 1
    assert scope_svc.classify(c, eng.id, "app.example.test").decision is Decision.ALLOW
    assert scope_svc.classify(c, eng.id, "admin.api.example.test").decision is Decision.DENY

    # A new draft copies v1; v1 stays active until v2 is approved.
    d2 = scope_svc.create_draft(c, eng.id)
    assert d2.version_no == 2 and d2.based_on_id == v1.id
    assert {r.value_norm for r in d2.rules} == {r.value_norm for r in v1.rules}
    scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="exclude", value="app.example.test"))  # type: ignore[arg-type]
    assert scope_svc.classify(c, eng.id, "app.example.test").decision is Decision.ALLOW
    preview = scope_svc.classify(c, eng.id, "app.example.test", preview_draft=True)
    assert preview.decision is Decision.DENY and not preview.authorizes_new_work

    d2 = scope_svc.get_version(c, eng.id, "draft")
    v2 = scope_svc.approve(c, eng.id, d2.id, d2.row_version)
    assert v2.status is ScopeStatus.APPROVED
    assert scope_svc.get_version(c, eng.id, 1).status is ScopeStatus.SUPERSEDED
    assert scope_svc.classify(c, eng.id, "app.example.test").decision is Decision.DENY
    assert [v.version_no for v in scope_svc.list_versions(c, eng.id)] == [1, 2]

    actions = [e.action for e in list_events(c, eng.id, limit=1000)]
    assert actions.count("scope.approve") == 2
    assert "scope.classify" in actions


def test_approval_requirements() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    draft = scope_svc.create_draft(c, eng.id)
    with pytest.raises(ValidationFailed, match="source_ref"):
        scope_svc.approve(c, eng.id, draft.id, draft.row_version)
    draft = scope_svc.update_draft(
        c, eng.id, scope_svc.DraftFields(source_ref="doc.md"), draft.row_version
    )
    with pytest.raises(ValidationFailed, match="include rule"):
        scope_svc.approve(c, eng.id, draft.id, draft.row_version)


def test_approval_requires_reviewed_row_version() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    draft = scope_svc.create_draft(c, eng.id, scope_svc.DraftFields(source_ref="doc"))
    scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="include", value="app.example.test"))  # type: ignore[arg-type]
    with pytest.raises(Conflict):
        scope_svc.approve(c, eng.id, draft.id, draft.row_version)  # stale: a rule was added


def test_approved_versions_are_immutable_at_db_level() -> None:
    paths = helpers.workspace()
    c = helpers.ctx(paths)
    eng = helpers.engagement(c)
    v1 = helpers.approved_scope(c, eng)
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        c.conn.execute("UPDATE scope_version SET notes = 'x' WHERE id = ?", (v1.id,))
    with pytest.raises(sqlite3.IntegrityError, match="draft"):
        c.conn.execute(
            "INSERT INTO scope_rule(id, engagement_id, scope_version_id, effect, kind, value_raw,"
            " value_norm, rule_key, position, created_at, created_by)"
            " VALUES ('scr_01JDX9W3K8Q4V7T2M5N6P8R0SA', ?, ?, 'include', 'host', 'x.test',"
            " 'x.test', 'k', 99, 'now', ?)",
            (eng.id, v1.id, c.actor.id),
        )
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        c.conn.execute("DELETE FROM scope_rule WHERE scope_version_id = ?", (v1.id,))
    with pytest.raises(sqlite3.IntegrityError):
        c.conn.execute("DELETE FROM scope_version WHERE id = ?", (v1.id,))


def test_audit_log_is_append_only() -> None:
    c = helpers.ctx(helpers.workspace())
    helpers.engagement(c)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        c.conn.execute("UPDATE audit_event SET action = 'x'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        c.conn.execute("DELETE FROM audit_event")


def test_one_draft_at_a_time_and_duplicate_rules() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    scope_svc.create_draft(c, eng.id)
    with pytest.raises(Conflict):
        scope_svc.create_draft(c, eng.id)
    scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="include", value="App.Example.Test"))  # type: ignore[arg-type]
    with pytest.raises(Conflict):
        scope_svc.add_rule(
            c, eng.id, scope_svc.AddRule(effect="include", value="app.example.test.")
        )  # type: ignore[arg-type]


def test_withdrawn_draft_is_kept_and_cannot_be_approved() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    d = scope_svc.create_draft(c, eng.id, scope_svc.DraftFields(source_ref="doc"))
    scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="include", value="a.example.test"))  # type: ignore[arg-type]
    w = scope_svc.withdraw_draft(c, eng.id)
    assert w.status is ScopeStatus.WITHDRAWN
    with pytest.raises(InvalidTransition):
        scope_svc.approve(c, eng.id, d.id, w.row_version)
    assert len(scope_svc.list_versions(c, eng.id)) == 1


def test_expired_scope_cannot_be_approved() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    with pytest.raises(ValidationFailed, match="past"):
        helpers.approved_scope(c, eng, expires_at="2020-01-01T00:00:00Z")


def test_engagement_status_transitions_and_concurrency() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    active = eng_svc.set_status(c, eng.id, EngagementStatus.ACTIVE, eng.row_version)
    with pytest.raises(Conflict):
        eng_svc.set_status(c, eng.id, EngagementStatus.PAUSED, eng.row_version)  # stale
    closed = eng_svc.set_status(c, eng.id, EngagementStatus.CLOSED, active.row_version)
    with pytest.raises(InvalidTransition):
        eng_svc.set_status(c, eng.id, EngagementStatus.ACTIVE, closed.row_version)


def test_engagement_requires_authorization_reference() -> None:
    c = helpers.ctx(helpers.workspace())
    prog = eng_svc.create_program(c, eng_svc.CreateProgram(name="P"))
    with pytest.raises(Exception, match="authorization_ref"):
        eng_svc.CreateEngagement(
            program_id=prog.id, name="n", objective="o", owner="w", authorization_ref="   "
        )


def test_unknown_ids_are_not_found() -> None:
    c = helpers.ctx(helpers.workspace())
    with pytest.raises(NotFound):
        scope_svc.classify(c, "eng_01JDX9W3K8Q4V7T2M5N6P8R0SA", "app.example.test")
