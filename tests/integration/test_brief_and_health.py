"""The brief leads with accepted facts and ends with next steps; the check names what it skipped."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import typer
from test_reports import FIXTURES, engagement_with_work

import helpers
from rtic.application import briefing, reports
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scope as scope_svc
from rtic.interfaces.cli.main import app


def steps(c: Any, eid: str) -> list[str]:
    return [s["code"] for s in briefing.engagement_brief(c, eid)["next_steps"]]


def test_next_steps_follow_the_state_of_the_work() -> None:
    c = helpers.ctx(helpers.workspace("steps"))
    eng = helpers.engagement(c)
    assert steps(c, eng.id) == ["draft_scope"]
    scope_svc.create_draft(c, eng.id, scope_svc.DraftFields(source_ref="x"))
    [step] = briefing.engagement_brief(c, eng.id)["next_steps"]
    assert step["code"] == "approve_scope" and step["who"] == "human"
    assert step["command"] == f"rtic scope approve {eng.id}"
    scope_svc.add_rule(
        c,
        eng.id,
        scope_svc.AddRule.model_validate({"effect": "include", "value": "*.example.test"}),
    )
    draft = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, draft.id, draft.row_version)
    assert steps(c, eng.id) == ["import"]
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    assert steps(c, eng.id) == ["plan"]
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    found = steps(c, eng.id)
    assert found == ["decide_applicability", "do_open_work"]


def test_accepted_facts_come_first_and_carry_evidence() -> None:
    c, eid = engagement_with_work()
    brief = briefing.engagement_brief(c, eid)
    assert list(brief)[:2] == ["engagement", "accepted"]
    accepted = brief["accepted"]
    assert accepted["findings_total"] == 1
    [f] = accepted["findings"]
    assert f["evidence"][0].startswith("evd_") and f["severity"] == "medium"
    outcomes = {r["outcome"] for r in accepted["results"]}
    assert outcomes == {"issue_observed", "no_issue_observed"}  # inconclusive settles nothing
    for r in accepted["results"]:
        assert r["id"].startswith("obl_") and r["evidence"] and r["subject"] and r["control_id"]
    assert accepted["results_total"] == len(accepted["results"]) == 2


def test_open_proposals_are_labelled_as_unreviewed() -> None:
    c, eid = engagement_with_work()
    todo = obl.list_obligations(c, eid, state="open", limit=1)["items"][0]
    a = obl.AttemptInput.model_validate({"outcome": "issue_observed", "summary": "s"})
    obl.submit_attempt_proposal(c, eid, todo["id"], a)
    brief = briefing.engagement_brief(c, eid)
    [p] = brief["attention"]["proposed_attempts"]
    assert p["label"] == "unreviewed"
    step = next(s for s in brief["next_steps"] if s["code"] == "decide_proposals")
    assert step["who"] == "human" and step["count"] == 1
    assert todo["id"] not in str(brief["accepted"])


def test_the_check_says_what_passed_and_what_it_skipped() -> None:
    c, eid = engagement_with_work()
    r = reports.report_checks(c, eid)
    shown = {i["code"] for i in r["items"]}
    skipped = {s["code"]: s["reason"] for s in r["skipped"]}
    assert set(r["passed"]) & shown == set() and "scope_missing" in r["passed"]
    assert "no quote" in skipped["quote_not_found"].lower()
    every = shown | set(r["passed"]) | set(skipped)
    empty = helpers.ctx(helpers.workspace("nothing"))
    bare = reports.report_checks(empty, helpers.engagement(empty).id)
    assert every == {i["code"] for i in bare["items"]} | set(bare["passed"]) | {
        s["code"] for s in bare["skipped"]
    }
    assert "finding_incomplete" in {s["code"] for s in bare["skipped"]}


def test_accepted_results_without_support_are_named() -> None:
    c, eid = engagement_with_work()
    todo = obl.list_obligations(c, eid, state="open", limit=1)["items"][0]
    a = obl.AttemptInput.model_validate({"outcome": "no_issue_observed", "summary": "s"})
    r = obl.record_attempt(c, eid, todo["id"], a, todo["row_version"])
    obl.review_obligation(c, eid, r["id"], "accepted", "", r["row_version"])
    items = {i["code"]: i for i in reports.report_checks(c, eid)["items"]}
    assert items["accepted_without_evidence"]["ids"] == [todo["id"]]
    # The two results of the fixture and this one say neither the conditions nor what was left out.
    assert todo["id"] in items["accepted_with_gaps"]["ids"]
    assert items["accepted_with_gaps"]["level"] == "open"


def test_every_suggested_command_exists() -> None:
    """The commands are shown to people as they are, so each one has to parse."""
    source = Path(briefing.__file__).read_text()
    commands = {tuple(m.split()) for m in re.findall(r'f"rtic ([^"]+)"', source)}
    assert len(commands) >= 10
    root = typer.main.get_command(app)
    for words in commands:
        cmd: Any = root
        names = list(words)
        while hasattr(cmd, "commands"):
            cmd = cmd.commands[names.pop(0)]
        options = {o for p in cmd.params for o in p.opts}
        assert {w for w in names if w.startswith("--")} <= options, words


def test_the_workbench_has_a_view_for_every_step() -> None:
    codes = set(re.findall(r'step\(\s*"([a-z_]+)"', Path(briefing.__file__).read_text()))
    static = Path(briefing.__file__).parents[1] / "interfaces" / "web" / "static" / "js"
    text = (static / "views-work.mjs").read_text()
    block = text[text.index("const STEP_VIEW") : text.index("export function overview")]
    assert codes == set(re.findall(r"^  ([a-z_]+):", block, re.MULTILINE)) and len(codes) > 10
