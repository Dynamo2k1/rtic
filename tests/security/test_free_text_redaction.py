"""Whatever people or agents type is redacted before it is stored, in every field.

The test looks for the secret in the whole database, so a new free-text field that forgets the
redaction fails here once a step below fills it."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import helpers
from rtic.application import engagements as eng_svc
from rtic.application import history, proposals, reports, tasks
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scope as scope_svc
from rtic.application.context import ServiceContext

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
MARK = "RTICFAKEtyped"


def secret(where: str) -> str:
    return f"see {where}, Authorization: Bearer {MARK}{where}0123456789"


def stored(c: ServiceContext) -> list[str]:
    """Places in the database that hold the secret, as table.column: text."""
    tables = [
        r[0]
        for r in c.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        if not r[0].startswith("sqlite_")
    ]
    return [
        f"{table}.{key}: {str(row[key])[:120]}"
        for table in tables
        for row in c.conn.execute(f"SELECT * FROM {table}")
        for key in row.keys()  # noqa: SIM118
        if MARK in str(row[key])
    ]


def prepared() -> tuple[ServiceContext, str]:
    c = helpers.ctx(helpers.workspace("typed"))
    prog = eng_svc.create_program(
        c, eng_svc.CreateProgram(name="Typed", description=secret("program"))
    )
    eng = eng_svc.create_engagement(
        c,
        eng_svc.CreateEngagement(
            program_id=prog.id,
            name="Typed",
            objective=secret("objective"),
            owner="alice",
            authorization_ref=secret("authorization"),
        ),
    )
    scope_svc.create_draft(
        c,
        eng.id,
        scope_svc.DraftFields(
            source_ref=secret("source"),
            notes=secret("notes"),
            constraints_text=secret("constraints"),
        ),
    )
    draft = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.update_draft(
        c, eng.id, scope_svc.DraftFields(retention_text=secret("retention")), draft.row_version
    )
    scope_svc.add_rule(
        c,
        eng.id,
        scope_svc.AddRule.model_validate(
            {"effect": "include", "value": "*.example.test", "note": secret("rule")}
        ),
    )
    draft = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, draft.id, draft.row_version)
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    return c, eng.id


def test_setup_text_is_redacted() -> None:
    c, eid = prepared()
    assert stored(c) == []
    assert "see objective" in c.engagement(eid).objective  # only the secret goes


def test_notes_and_reasons_are_redacted() -> None:
    c, eid = prepared()
    todo = obl.list_obligations(c, eid, filters={"applicability": "applicable"}, limit=100)["items"]
    a, b, d = todo[:3]
    obl.set_applicability(
        c, eid, a["id"], "not_applicable", secret("not-applicable"), a["row_version"]
    )
    obl.set_execution(c, eid, b["id"], "blocked", b["row_version"], blocker=secret("blocker"))
    row = obl.get_obligation(c, eid, b["id"])
    obl.set_execution(c, eid, b["id"], "planned", row["row_version"], reason=secret("unblocked"))
    attempt = obl.AttemptInput.model_validate({"outcome": "no_issue_observed", "summary": "s"})
    done = obl.record_attempt(c, eid, d["id"], attempt, d["row_version"])
    obl.review_obligation(c, eid, d["id"], "disputed", secret("review"), done["row_version"])

    f = obl.create_finding(c, eid, obl.FindingInput(title="Draft"))
    obl.review_finding(c, eid, f["id"], "rejected", secret("finding"), f["row_version"])

    p = proposals.create_proposal(
        c,
        eid,
        proposals.ProposalInput(kind="review_note", subject_id=d["id"], text=secret("proposal")),
    )
    proposals.decide_proposal(c, eid, p["id"], accept=False, note=secret("decision"))

    new: Callable[[str], str] = lambda title: str(  # noqa: E731
        tasks.create_task(
            c,
            eid,
            tasks.CreateTask(kind="documentation", title=title, note=secret("task-note")),
        )["id"]
    )
    first, second = new(secret("task-title")), new("Second")
    tasks.claim(c, eid, first)
    tasks.release(c, eid, first, secret("release"))
    tasks.close(c, eid, second, "cancelled", secret("cancel"))
    assert stored(c) == []


def test_a_decision_on_a_change_is_redacted() -> None:
    c, eid = prepared()
    d = obl.list_obligations(c, eid, filters={"applicability": "applicable"}, limit=1)["items"][0]
    attempt = obl.AttemptInput.model_validate({"outcome": "no_issue_observed", "summary": "s"})
    obl.record_attempt(c, eid, d["id"], attempt, d["row_version"])
    scope_svc.create_draft(c, eid)
    scope_svc.add_rule(
        c,
        eid,
        scope_svc.AddRule.model_validate({"effect": "exclude", "value": "app.example.test"}),
    )
    draft = scope_svc.get_version(c, eid, "draft")
    scope_svc.approve(c, eid, draft.id, draft.row_version)
    change = history.list_changes(c, eid)["items"][0]
    history.decide_change(c, eid, change["id"], "dismiss", secret("change"), change["row_version"])
    assert stored(c) == []


def test_the_report_check_reads_every_text_the_report_prints() -> None:
    """Old records are not rewritten, so the check has to find what older versions stored."""
    c, eid = prepared()
    a, b = obl.list_obligations(c, eid, filters={"applicability": "applicable"}, limit=2)["items"]
    obl.set_execution(c, eid, a["id"], "blocked", a["row_version"], blocker="x")
    obl.set_applicability(c, eid, b["id"], "not_applicable", "x", b["row_version"])
    scope_id = scope_svc.get_version(c, eid, "active").id
    old = secret("old")
    cases = [
        ("UPDATE assessment_obligation SET blocker = ? WHERE id = ?", a["id"]),
        ("UPDATE assessment_obligation SET na_reason = ? WHERE id = ?", b["id"]),
        ("UPDATE engagement SET objective = ? WHERE id = ?", eid),
        ("UPDATE engagement SET authorization_ref = ? WHERE id = ?", eid),
        ("UPDATE scope_version SET constraints_text = ? WHERE id = ?", scope_id),
        ("UPDATE scope_version SET source_ref = ? WHERE id = ?", scope_id),
    ]
    # Approved scope versions cannot be edited; an older version of RTIC would have written this.
    for (name,) in c.conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'scope_version'"
    ).fetchall():
        c.conn.execute(f"DROP TRIGGER {name}")
    for sql, record in cases:
        c.conn.execute("SAVEPOINT s")
        c.conn.execute(sql, (old, record))
        items = {i["code"]: i for i in reports.report_checks(c, eid)["items"]}
        assert items.get("possible_secret", {}).get("ids") == [record], sql
        c.conn.execute("ROLLBACK TO s")
        c.conn.execute("RELEASE s")
