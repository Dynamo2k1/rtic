"""Confirmed findings after the first report: retests beside the original, and accepted risk."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_reports import engagement_with_work

import helpers
from rtic.application import briefing, reports, retests
from rtic.application import obligations as obl
from rtic.application import portability as port
from rtic.application.context import ServiceContext
from rtic.errors import InvalidTransition, PermissionDenied, ValidationFailed


def day(offset: int) -> str:
    return (datetime.now(UTC).date() + timedelta(days=offset)).isoformat()


def confirmed() -> tuple[ServiceContext, str, str]:
    c, eid = engagement_with_work()
    fid = next(f["id"] for f in obl.list_findings(c, eid) if f["status"] == "confirmed")
    return c, eid, fid


def one(c: ServiceContext, eid: str, fid: str) -> dict[str, Any]:
    return next(f for f in retests.list_retests(c, eid)["items"] if f["id"] == fid)


def retest(c: ServiceContext, eid: str, fid: str, outcome: str, review: str = "") -> str:
    place = one(c, eid, fid)["places"][0]
    evidence = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    attempt = obl.AttemptInput.model_validate(
        {"outcome": outcome, "summary": outcome, "evidence_ids": [evidence], "retest": True}
    )
    o = obl.record_attempt(c, eid, place["obligation_id"], attempt, place["row_version"])
    if review:
        obl.review_obligation(c, eid, o["id"], review, "because", o["row_version"])
    return str(o["deciding_attempt_id"])


def test_only_confirmed_findings_are_listed_and_start_untested() -> None:
    c, eid, fid = confirmed()
    got = retests.list_retests(c, eid)
    assert [f["id"] for f in got["items"]] == [fid]
    f = got["items"][0]
    assert f["state"] == "not_retested" and got["counts"]["not_retested"] == 1
    assert f["places"][0]["original"]["outcome"] == "issue_observed"
    assert f["places"][0]["retest"] is None


@pytest.mark.parametrize(
    ("outcome", "review", "state"),
    [
        ("issue_observed", "", "still_there"),
        ("issue_observed", "accepted", "still_there"),
        ("no_issue_observed", "", "to_review"),
        ("no_issue_observed", "disputed", "to_review"),
        ("no_issue_observed", "accepted", "not_observed"),
        ("no_issue_observed", "rejected", "not_retested"),
        ("inconclusive", "accepted", "inconclusive"),
    ],
)
def test_a_retest_counts_as_gone_only_when_a_person_accepted_it(
    outcome: str, review: str, state: str
) -> None:
    c, eid, fid = confirmed()
    before = one(c, eid, fid)["places"][0]["original"]
    aid = retest(c, eid, fid, outcome, review)
    f = one(c, eid, fid)
    assert f["state"] == state
    assert f["places"][0]["original"] == before  # the first result stands unchanged beside it
    assert f["places"][0]["retest"]["id"] == aid
    assert obl.get_finding(c, eid, fid)["status"] == "confirmed"  # a retest never edits a finding


def test_the_latest_retest_counts_and_reports_say_so(tmp_path: Path) -> None:
    c, eid, fid = confirmed()
    retest(c, eid, fid, "no_issue_observed", "accepted")
    last = retest(c, eid, fid, "issue_observed", "accepted")  # it came back
    f = one(c, eid, fid)
    assert f["state"] == "still_there" and f["places"][0]["retest"]["id"] == last
    assert f["places"][0]["retests"] == 2
    data = reports.report_data(c, eid)
    assert data["findings"]["confirmed"][0]["retest"]["state"] == "still_there"
    for fmt in ("html", "markdown", "csv-findings"):
        path = tmp_path / fmt
        reports.write_report(c, eid, path, fmt)
        assert "till there" in path.read_text() or "still_there" in path.read_text(), fmt


def test_one_place_still_open_keeps_the_finding_open() -> None:
    c, eid, fid = confirmed()
    evidence = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    attempts = []
    for item in obl.list_obligations(c, eid, state="open", limit=2)["items"]:
        a = obl.AttemptInput.model_validate(
            {"outcome": "issue_observed", "summary": "s", "evidence_ids": [evidence]}
        )
        o = obl.record_attempt(c, eid, item["id"], a, item["row_version"])
        obl.review_obligation(c, eid, o["id"], "accepted", "ok", o["row_version"])
        attempts.append(o["deciding_attempt_id"])
    draft = obl.FindingInput(title="Two places", attempt_ids=attempts, evidence_ids=[evidence])
    f = obl.create_finding(c, eid, draft)
    obl.review_finding(c, eid, f["id"], "confirmed", "ok", f["row_version"])
    assert len(one(c, eid, f["id"])["places"]) == 2
    retest(c, eid, f["id"], "no_issue_observed", "accepted")
    assert one(c, eid, f["id"])["state"] == "not_retested"
    assert one(c, eid, fid)["state"] == "not_retested"


# ------------------------------------------------------------------ accepted risk


def accept(c: ServiceContext, eid: str, fid: str, **kw: Any) -> dict[str, Any]:
    values = {"owner": "Head of IT", "reason": "replaced in spring", "until": day(30), **kw}
    return retests.accept_risk(c, eid, fid, retests.RiskInput.model_validate(values))


def test_accepted_risk_is_shown_until_its_day_and_then_asks_again(tmp_path: Path) -> None:
    c, eid, fid = confirmed()
    accept(c, eid, fid, until=day(30))
    risk = one(c, eid, fid)["risk"]
    assert (risk["owner"], risk["until"], risk["active"]) == ("Head of IT", day(30), True)
    assert obl.get_finding(c, eid, fid)["status"] == "confirmed"
    codes = {s["code"] for s in briefing.engagement_brief(c, eid)["next_steps"]}
    assert "risk_ended" not in codes
    for fmt in ("html", "markdown", "csv-findings"):
        reports.write_report(c, eid, tmp_path / fmt, fmt)
        assert "Head of IT" in (tmp_path / fmt).read_text(), fmt

    c.conn.execute("DROP TRIGGER risk_acceptance_fixed")
    c.conn.execute("UPDATE risk_acceptance SET until = ?", (day(-2),))
    assert one(c, eid, fid)["risk"]["active"] is False
    step = next(
        s for s in briefing.engagement_brief(c, eid)["next_steps"] if s["code"] == "risk_ended"
    )
    assert step["count"] == 1 and step["who"] == "human"
    assert "risk_ended" in {i["code"] for i in reports.report_checks(c, eid)["items"]}


def test_a_gone_finding_does_not_ask_about_its_risk_again() -> None:
    c, eid, fid = confirmed()
    accept(c, eid, fid)
    c.conn.execute("DROP TRIGGER risk_acceptance_fixed")
    c.conn.execute("UPDATE risk_acceptance SET until = ?", (day(-2),))
    retest(c, eid, fid, "no_issue_observed", "accepted")
    codes = {s["code"] for s in briefing.engagement_brief(c, eid)["next_steps"]}
    assert "risk_ended" not in codes


def test_renewing_and_ending_keep_every_decision() -> None:
    c, eid, fid = confirmed()
    accept(c, eid, fid, until=day(10))
    accept(c, eid, fid, until=day(20), reason="still waiting for the vendor")
    assert one(c, eid, fid)["risk"]["until"] == day(20)
    retests.end_risk(c, eid, fid, "fixed earlier than planned")
    assert one(c, eid, fid)["risk"] is None
    rows = c.conn.execute("SELECT until, ended_at, end_note FROM risk_acceptance ORDER BY rowid")
    assert [(r[0], bool(r[1]), r[2]) for r in rows] == [
        (day(10), True, "replaced by a new acceptance"),
        (day(20), True, "fixed earlier than planned"),
    ]
    with pytest.raises(InvalidTransition):
        retests.end_risk(c, eid, fid, "again")
    actions = [
        r[0] for r in c.conn.execute("SELECT action FROM audit_event ORDER BY seq DESC LIMIT 3")
    ]
    assert actions == ["finding.end_risk", "finding.accept_risk", "finding.accept_risk"]


@pytest.mark.parametrize(
    "bad",
    [
        {"until": day(0)},
        {"until": day(-1)},
        {"until": day(400)},
        {"until": "soon"},
        {"owner": " "},
        {"reason": ""},
    ],
)
def test_accepting_risk_needs_an_owner_a_reason_and_an_end(bad: dict[str, str]) -> None:
    c, eid, fid = confirmed()
    with pytest.raises((ValidationFailed, ValueError)):
        accept(c, eid, fid, **bad)
    assert one(c, eid, fid)["risk"] is None


def test_only_people_accept_risk_and_only_for_confirmed_findings() -> None:
    c, eid, fid = confirmed()
    agent = helpers.ctx(c.paths, "agent:bot")
    with pytest.raises(PermissionDenied):
        accept(agent, eid, fid)
    draft = next(f["id"] for f in obl.list_findings(c, eid) if f["status"] == "draft")
    with pytest.raises(InvalidTransition):
        accept(c, eid, draft)


def test_accepted_risk_is_redacted_fixed_and_survives_an_archive(tmp_path: Path) -> None:
    c, eid, fid = confirmed()
    accept(c, eid, fid, reason="see password=Sup3rS3cretValue")
    assert "Sup3r" not in one(c, eid, fid)["risk"]["reason"]
    with pytest.raises(Exception, match="fixed"):
        c.conn.execute("UPDATE risk_acceptance SET reason = 'other'")
    file = tmp_path / "a.rticx"
    port.export_engagement(c, eid, file)
    other = helpers.ctx(helpers.workspace("restored"), "human:bob")
    port.restore_archive(other, file)
    assert one(other, eid, fid)["risk"] == one(c, eid, fid)["risk"]
