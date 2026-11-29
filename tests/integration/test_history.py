"""Phase 5 gate: subject versions, import diff, staleness only for dependent records, triage of
false alarms, retest as a new attempt, and scope-change dependencies (spec §8, §14)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import helpers
from rtic.application import history, tasks
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scope as scope_svc
from rtic.application.context import ServiceContext
from rtic.errors import InvalidTransition, PermissionDenied, ValidationFailed

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"


def _op(c: ServiceContext, eid: str, method: str, path: str, gql: str | None = None) -> str:
    sql = "SELECT id FROM operation WHERE engagement_id = ? AND method = ? AND path = ?"
    args: list[Any] = [eid, method, path]
    if gql:
        sql += " AND graphql_operation_name = ?"
        args.append(gql)
    rows = c.conn.execute(sql, args).fetchall()
    assert len(rows) == 1, (method, path, gql, len(rows))
    return str(rows[0][0])


def concluded_on(c: ServiceContext, eid: str, subject_id: str) -> set[str]:
    """Obligations with a conclusion: a recorded outcome, or a not-applicable decision."""
    return {
        o["id"]
        for o in obl.list_obligations(c, eid, subject_id=subject_id, limit=100)["items"]
        if o["outcome"] != "unset" or o["applicability"] == "not_applicable"
    }


def conclude_all(c: ServiceContext, eid: str, subject_id: str) -> list[str]:
    """Record an accepted attempt on every applicable obligation of a subject."""
    done = []
    for item in obl.list_obligations(c, eid, subject_id=subject_id, limit=100)["items"]:
        if item["applicability"] != "applicable":
            continue
        o = obl.record_attempt(
            c,
            eid,
            item["id"],
            obl.AttemptInput.model_validate({"outcome": "no_issue_observed", "summary": "ok"}),
            item["row_version"],
        )
        o = obl.review_obligation(c, eid, o["id"], "accepted", "ok", o["row_version"])
        done.append(o["id"])
    return done


@pytest.fixture
def revised() -> dict[str, Any]:
    c = helpers.ctx(helpers.workspace("hist"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    first = imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    ops = {
        "items": _op(c, eng.id, "GET", "/api/items"),
        "login": _op(c, eng.id, "POST", "/api/login"),
        "feedback": _op(c, eng.id, "POST", "/api/feedback"),
        "getuser": _op(c, eng.id, "POST", "/graphql", "GetUser"),
        "settings": _op(c, eng.id, "POST", "/account/settings"),
    }
    concluded = {k: conclude_all(c, eng.id, v) for k, v in ops.items()}
    assert all(concluded.values()), concluded
    second = imp.import_file(c, eng.id, FIXTURES / "web-a-revised.har")
    return {
        "c": c,
        "eid": eng.id,
        "ops": ops,
        "concluded": concluded,
        "first": first,
        "second": second,
    }


def test_first_import_creates_baseline_versions_without_changes(revised: dict[str, Any]) -> None:
    c, eid, ops = revised["c"], revised["eid"], revised["ops"]
    h = revised["first"]["history"]
    assert h["material_changes"] == 0 and h["change_records"] == 0
    assert (
        h["operation_versions"]
        == c.conn.execute(
            "SELECT count(*) FROM operation WHERE first_seen_batch = ?",
            (revised["first"]["batch_id"],),
        ).fetchone()[0]
    )
    v = history.list_versions(c, eid, ops["items"])["items"]
    assert v[-1]["version_no"] == 1 and v[-1]["changes"] == {"first_observation": True}
    assert v[-1]["observed"]["auth_patterns"] == ["authorization+cookie+query_credential"]
    # Plans record the version they were generated against.
    o = obl.list_obligations(c, eid, subject_id=ops["items"], limit=1)["items"][0]
    assert o["subject_version_id"] == v[-1]["id"]


def test_revised_fixture_flags_only_dependent_records(revised: dict[str, Any]) -> None:
    c, eid, ops, concluded = revised["c"], revised["eid"], revised["ops"], revised["concluded"]
    h = revised["second"]["history"]
    assert h["material_changes"] == 2  # items (auth + new param) and login (new param)
    stale_ids = {
        o["id"] for o in obl.list_obligations(c, eid, freshness="stale", limit=100)["items"]
    }
    assert stale_ids == concluded_on(c, eid, ops["items"]) | concluded_on(c, eid, ops["login"])
    assert set(concluded["items"]) | set(concluded["login"]) <= stale_ids
    assert h["obligations_marked_stale"] == len(stale_ids) == h["change_records"]
    for key in ("feedback", "getuser", "settings"):
        for oid in concluded[key]:
            o = obl.get_obligation(c, eid, oid)
            assert o["freshness"] == "current" and o["review"] == "accepted", (key, o["freshness"])
    # Older conclusions are preserved: outcome, review and the deciding attempt are untouched.
    for oid in concluded["items"]:
        o = obl.get_obligation(c, eid, oid)
        assert (o["outcome"], o["review"], o["execution"]) == (
            "no_issue_observed",
            "accepted",
            "completed",
        )
        assert o["attempts"] == 1
    reasons = " ".join(
        ch["reason"] for ch in history.list_changes(c, eid, status="open", limit=100)["items"]
    )
    assert "new parameter query:sort" in reasons
    assert "observed without authentication indicators" in reasons
    assert "new parameter body_json:otp" in reasons
    # Stale accepted results leave current reviewed coverage.
    cov = obl.coverage(c, eid)
    assert cov["counts"]["stale"] == len(concluded["items"]) + len(concluded["login"])


def test_import_diff_is_explainable(revised: dict[str, Any]) -> None:
    c, eid, ops = revised["c"], revised["eid"], revised["ops"]
    d = history.import_diff(c, eid)
    assert d["batch"]["id"] == revised["second"]["batch_id"]
    assert d["previous_batch"]["id"] == revised["first"]["batch_id"]
    new = {(o["method"], o["path"]) for o in d["operations"]["new"]["items"]}
    assert new == {("GET", "/api/v2/items")}
    changed = {o["id"]: o for o in d["operations"]["changed"]["items"]}
    assert set(changed) == {ops["items"], ops["login"], ops["feedback"]}
    assert changed[ops["items"]]["material"] and changed[ops["login"]]["material"]
    fb = changed[ops["feedback"]]
    assert not fb["material"] and fb["changes"]["new_response_statuses"] == [201]
    assert changed[ops["items"]]["changes"]["new_auth_patterns"] == ["none"]
    assert d["operations"]["reobserved_unchanged"]["total"] == 1  # GetUser
    not_seen = {o["id"] for o in d["operations"]["not_reobserved"]["items"]}
    assert ops["settings"] in not_seen and ops["getuser"] not in not_seen
    params = {
        (p["location"], p["name"]) for p in d["parameters"]["new_on_existing_operations"]["items"]
    }
    assert params == {("query", "sort"), ("body_json", "otp")}
    assert (
        d["staleness"]["change_records"]["total"] == revised["second"]["history"]["change_records"]
    )
    # The historical diff of the first batch stays answerable.
    d1 = history.import_diff(c, eid, revised["first"]["batch_id"])
    assert d1["previous_batch"] is None and d1["operations"]["changed"]["total"] == 0


def test_reimport_of_same_revised_file_is_a_noop(revised: dict[str, Any]) -> None:
    c, eid = revised["c"], revised["eid"]
    again = imp.import_file(c, eid, FIXTURES / "web-a-revised.har")
    assert again["duplicate_of"] == revised["second"]["batch_id"]
    assert (
        c.conn.execute("SELECT count(*) FROM change_record").fetchone()[0]
        == (revised["second"]["history"]["change_records"])
    )


def test_dry_run_previews_staleness_without_writing() -> None:
    c = helpers.ctx(helpers.workspace("dry"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    conclude_all(c, eng.id, _op(c, eng.id, "GET", "/api/items"))
    preview = imp.import_file(c, eng.id, FIXTURES / "web-a-revised.har", dry_run=True)
    assert preview["history"]["obligations_marked_stale"] > 0
    assert c.conn.execute("SELECT count(*) FROM change_record").fetchone()[0] == 0
    assert not obl.list_obligations(c, eng.id, freshness="stale")["items"]


def test_false_alarm_dismissal_restores_freshness(revised: dict[str, Any]) -> None:
    c, eid, concluded = revised["c"], revised["eid"], revised["concluded"]
    oid = concluded["login"][0]
    chg = history.list_changes(c, eid, obligation_id=oid)["items"]
    assert len(chg) == 1
    task = tasks.list_tasks(c, eid, kind="triage_change")["items"]
    assert any(t["subject_id"] == oid and t["status"] == "open" for t in task)
    with pytest.raises(ValidationFailed):
        history.decide_change(c, eid, chg[0]["id"], "dismiss", " ", chg[0]["row_version"])
    agent = helpers.ctx(c.paths, "agent:claude-code")
    with pytest.raises(PermissionDenied):
        history.decide_change(agent, eid, chg[0]["id"], "dismiss", "no", chg[0]["row_version"])
    out = history.decide_change(
        c,
        eid,
        chg[0]["id"],
        "dismiss",
        "otp is optional; not in tested flow",
        chg[0]["row_version"],
    )
    assert out["status"] == "dismissed" and out["decided_by"]
    o = obl.get_obligation(c, eid, oid)
    assert o["freshness"] == "current" and o["review"] == "accepted"
    # The decision is preserved in history and the triage task is closed.
    events = [
        e
        for e in c.conn.execute(
            "SELECT dimension, from_value, to_value FROM obligation_event"
            " WHERE obligation_id = ? ORDER BY seq",
            (oid,),
        )
    ]
    assert [tuple(e) for e in events if e[0] == "freshness"] == [
        ("freshness", "current", "stale"),
        ("freshness", "stale", "current"),
    ]
    t = [
        x for x in tasks.list_tasks(c, eid, kind="triage_change")["items"] if x["subject_id"] == oid
    ]
    assert t[0]["status"] == "done"
    # A dismissed change can be reconsidered; resolved ones cannot.
    again = history.decide_change(c, eid, out["id"], "confirm", "on reflection", out["row_version"])
    assert again["status"] == "confirmed"
    assert obl.get_obligation(c, eid, oid)["freshness"] == "needs_retest"


def test_confirm_then_retest_is_a_new_attempt(revised: dict[str, Any]) -> None:
    c, eid, concluded = revised["c"], revised["eid"], revised["concluded"]
    oid = concluded["items"][0]
    chg = history.list_changes(c, eid, obligation_id=oid)["items"][0]
    history.decide_change(c, eid, chg["id"], "confirm", "unauthenticated access seen", 1)
    o = obl.get_obligation(c, eid, oid)
    assert o["freshness"] == "needs_retest"
    first_attempt = o["deciding_attempt_id"]
    old_version = o["subject_version_id"]
    # A normal attempt on a stale conclusion is recorded as a retest automatically.
    o = obl.record_attempt(
        c,
        eid,
        oid,
        obl.AttemptInput.model_validate(
            {"outcome": "issue_observed", "summary": "retested without auth"}
        ),
        o["row_version"],
    )
    assert o["freshness"] == "retested" and o["review"] == "unreviewed"
    assert o["attempts"] == 2 and o["deciding_attempt_id"] != first_attempt
    assert o["subject_version_id"] != old_version
    full = obl.get_obligation(c, eid, oid)
    retest = next(a for a in full["attempt_records"] if a["id"] == o["deciding_attempt_id"])
    assert retest["is_retest"] == 1
    assert any(a["id"] == first_attempt for a in full["attempt_records"])
    assert history.get_change(c, eid, chg["id"])["status"] == "resolved"
    with pytest.raises(InvalidTransition):
        history.decide_change(c, eid, chg["id"], "dismiss", "x", 3)
    obl.review_obligation(c, eid, oid, "accepted", "confirmed issue", o["row_version"])
    cov = obl.coverage(c, eid)
    assert cov["counts"]["stale"] == len(concluded["items"]) + len(concluded["login"]) - 1


def test_scope_change_marks_only_now_out_of_scope_subjects() -> None:
    c = helpers.ctx(helpers.workspace("scopechg"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    api_ops = [
        r[0]
        for r in c.conn.execute(
            "SELECT o.id FROM operation o JOIN interface i ON i.id = o.interface_id"
            " WHERE i.identity_key LIKE '%//api.example.test:%'"
        )
    ]
    app_op = _op(c, eng.id, "GET", "/api/items")
    api_done = [x for op in api_ops for x in conclude_all(c, eng.id, op)]
    app_done = conclude_all(c, eng.id, app_op)
    scope_svc.create_draft(c, eng.id)
    scope_svc.add_rule(
        c,
        eng.id,
        scope_svc.AddRule.model_validate({"effect": "exclude", "value": "api.example.test"}),
    )
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)
    stale = {
        o["id"] for o in obl.list_obligations(c, eng.id, freshness="stale", limit=100)["items"]
    }
    expected = set().union(*(concluded_on(c, eng.id, op) for op in api_ops))
    assert stale == expected and set(api_done) <= stale
    assert all(obl.get_obligation(c, eng.id, x)["freshness"] == "current" for x in app_done)
    reasons = {ch["reason"] for ch in history.list_changes(c, eng.id, limit=100)["items"]}
    assert all("classifies the subject as deny" in r for r in reasons)


def test_migrated_operations_without_versions_still_diff() -> None:
    """Operations imported before migration 0005 have no version rows; new params still count."""
    c = helpers.ctx(helpers.workspace("legacy"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    login = _op(c, eng.id, "POST", "/api/login")
    done = conclude_all(c, eng.id, login)
    c.conn.execute("PRAGMA foreign_keys = OFF")
    c.conn.execute("DROP TRIGGER subject_version_immutable")
    c.conn.execute("UPDATE assessment_obligation SET subject_version_id = NULL")
    c.conn.execute("DELETE FROM subject_version")
    c.conn.execute("PRAGMA foreign_keys = ON")
    r = imp.import_file(c, eng.id, FIXTURES / "web-a-revised.har")
    assert r["history"]["material_changes"] >= 2
    assert {
        o["id"] for o in obl.list_obligations(c, eng.id, freshness="stale", limit=100)["items"]
    } >= set(done)
