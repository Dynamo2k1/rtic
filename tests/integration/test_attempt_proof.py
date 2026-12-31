"""Evidence with a role and a quote, and what a test did not try."""

from __future__ import annotations

from typing import Any

import pytest
from test_reports import FIXTURES

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import portability, reports
from rtic.application.context import ServiceContext
from rtic.errors import NotFound, ValidationFailed


@pytest.fixture
def work() -> tuple[ServiceContext, str, list[dict[str, Any]], list[str]]:
    c = helpers.ctx(helpers.workspace("proof"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=())
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    todo = obl.list_obligations(c, eng.id, filters={"applicability": "applicable"}, limit=100)
    evidence = [
        r[0]
        for r in c.conn.execute(
            "SELECT id FROM evidence_artifact WHERE content LIKE '%/api/items?page=1%'"
            " UNION ALL SELECT * FROM (SELECT id FROM evidence_artifact"
            " WHERE content NOT LIKE '%/api/items?page=1%' ORDER BY id LIMIT 2)"
        )
    ]
    return c, eng.id, todo["items"], evidence


QUOTE = "GET https://app.example.test/api/items?page=1"


def attempt(**kw: Any) -> obl.AttemptInput:
    return obl.AttemptInput.model_validate({"outcome": "issue_observed", "summary": "s", **kw})


def codes(record: dict[str, Any]) -> set[str]:
    return {w["code"] for w in record["warnings"]}


def test_roles_and_quotes_are_kept_and_checked(work: Any) -> None:
    c, eid, todo, (proof, base, other) = work
    a = attempt(
        evidence=[
            {"evidence_id": proof, "role": "proof", "quote": QUOTE},
            {"evidence_id": base, "role": "baseline"},
        ],
        evidence_ids=[other, proof],  # naming one twice is no conflict
        not_tried="Other tenants",
    )
    obl.record_attempt(c, eid, todo[0]["id"], a, todo[0]["row_version"])
    rec = obl.get_obligation(c, eid, todo[0]["id"])["attempt_records"][0]
    assert sorted(rec["evidence"]) == sorted([proof, base, other])
    use = {u["evidence_id"]: u for u in rec["evidence_use"]}
    assert use[proof] == {
        "evidence_id": proof,
        "role": "proof",
        "quote": QUOTE,
        "quote_check": "matched",
        "in_baseline": False,
    }
    assert use[base]["role"] == "baseline" and use[base]["quote_check"] is None
    assert use[other]["role"] is None
    assert rec["not_tried"] == "Other tenants" and rec["warnings"] == []


def test_an_altered_quote_is_refused_and_nothing_is_stored(work: Any) -> None:
    c, eid, todo, (proof, *_) = work
    a = attempt(evidence=[{"evidence_id": proof, "role": "proof", "quote": QUOTE + "00"}])
    for call in (
        lambda: obl.record_attempt(c, eid, todo[0]["id"], a, todo[0]["row_version"]),
        lambda: obl.submit_attempt_proposal(c, eid, todo[0]["id"], a),
    ):
        with pytest.raises(ValidationFailed, match="quote not found") as err:
            call()
        assert err.value.details["evidence_id"] == proof
    assert c.conn.execute("SELECT count(*) FROM attempt").fetchone()[0] == 0


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        ([], {"no_proof"}),
        (["proof"], {"proof_without_baseline"}),
        (["proof", "baseline"], set()),
    ],
)
def test_an_issue_without_proof_or_baseline_warns(
    work: Any, evidence: list[str], expected: set[str]
) -> None:
    c, eid, todo, ids = work
    use = [{"evidence_id": i, "role": r} for i, r in zip(ids, evidence, strict=False)]
    out = obl.submit_attempt_proposal(c, eid, todo[0]["id"], attempt(evidence=use))
    assert codes(out) == expected
    rec = obl.get_obligation(c, eid, todo[0]["id"])["attempt_records"][0]
    assert rec["warnings"] == out["warnings"]


def test_a_quote_that_the_baseline_also_holds_shows_no_difference(work: Any) -> None:
    c, eid, todo, (proof, base, _) = work
    common = "https://app.example.test/"
    use = [
        {"evidence_id": proof, "role": "proof", "quote": common},
        {"evidence_id": base, "role": "baseline"},
    ]
    assert codes(obl.submit_attempt_proposal(c, eid, todo[0]["id"], attempt(evidence=use))) == {
        "quote_in_baseline"
    }


def test_no_issue_observed_asks_for_conditions_and_what_was_not_tried(work: Any) -> None:
    c, eid, todo, _ = work
    a = attempt(outcome="no_issue_observed")
    assert codes(obl.submit_attempt_proposal(c, eid, todo[0]["id"], a)) == {
        "no_conditions",
        "not_tried_unknown",
    }
    a = attempt(outcome="no_issue_observed", conditions="as a guest", not_tried="as an admin")
    assert codes(obl.submit_attempt_proposal(c, eid, todo[0]["id"], a)) == set()


def test_accepting_a_proposal_keeps_roles_quotes_and_gaps(work: Any) -> None:
    c, eid, todo, (proof, base, _) = work
    use = [
        {"evidence_id": proof, "role": "proof", "quote": QUOTE},
        {"evidence_id": base, "role": "baseline"},
    ]
    out = obl.submit_attempt_proposal(c, eid, todo[0]["id"], attempt(evidence=use, not_tried="PUT"))
    obl.accept_attempt_proposal(c, eid, out["attempt_id"], todo[0]["row_version"])
    old, new = obl.get_obligation(c, eid, todo[0]["id"])["attempt_records"]
    assert new["evidence_use"] == old["evidence_use"] and new["not_tried"] == "PUT"


def test_bad_evidence_use_is_refused(work: Any) -> None:
    c, eid, todo, (proof, *_) = work

    def submit(*use: dict[str, str]) -> None:
        obl.submit_attempt_proposal(c, eid, todo[0]["id"], attempt(evidence=list(use)))

    with pytest.raises(ValidationFailed, match="twice"):
        submit({"evidence_id": proof, "role": "proof"}, {"evidence_id": proof, "role": "baseline"})
    with pytest.raises(NotFound):
        submit({"evidence_id": "evd_01AAAAAAAAAAAAAAAAAAAAAAAA", "role": "proof"})
    with pytest.raises(ValueError, match="at least"):
        attempt(evidence=[{"evidence_id": proof, "quote": "200"}])


def test_a_pasted_secret_in_a_quote_is_redacted(work: Any) -> None:
    c, eid, todo, (proof, *_) = work
    quote = "Authorization: Bearer RTICFAKEquoted0123456789"
    out = obl.submit_attempt_proposal(
        c, eid, todo[0]["id"], attempt(evidence=[{"evidence_id": proof, "quote": quote}])
    )
    assert "quote_not_checked" in codes(out)
    assert "RTICFAKE" not in str(
        [tuple(r) for r in c.conn.execute("SELECT * FROM attempt_evidence")]
    )


def test_attempts_from_before_this_was_asked_do_not_warn(work: Any) -> None:
    c, eid, todo, _ = work
    obl.submit_attempt_proposal(c, eid, todo[0]["id"], attempt())
    c.conn.execute("DROP TRIGGER attempt_immutable")
    c.conn.execute("UPDATE attempt SET not_tried = NULL")
    rec = obl.get_obligation(c, eid, todo[0]["id"])["attempt_records"][0]
    assert rec["warnings"] == [] and rec["not_tried"] is None


def reported(work: Any) -> tuple[ServiceContext, str, str, str]:
    """A confirmed finding with a quoted proof but no baseline, and a clean result with a gap."""
    c, eid, todo, (proof, *_) = work
    use = [{"evidence_id": proof, "role": "proof", "quote": QUOTE}]
    done = obl.record_attempt(c, eid, todo[0]["id"], attempt(evidence=use), todo[0]["row_version"])
    obl.review_obligation(c, eid, done["id"], "accepted", "", done["row_version"])
    att = done["deciding_attempt_id"]
    f = obl.create_finding(
        c, eid, obl.FindingInput(title="F", evidence_ids=[proof], attempt_ids=[att])
    )
    obl.review_finding(c, eid, f["id"], "confirmed", "", f["row_version"])
    clean = obl.record_attempt(
        c,
        eid,
        todo[1]["id"],
        attempt(
            outcome="no_issue_observed",
            conditions="guest",
            not_tried="Admin accounts",
            evidence_ids=[proof],
        ),
        todo[1]["row_version"],
    )
    obl.review_obligation(c, eid, clean["id"], "accepted", "", clean["row_version"])
    return c, eid, f["id"], proof


def test_the_report_shows_the_quote_and_the_gaps(work: Any) -> None:
    c, eid, *_ = reported(work)
    data = reports.report_data(c, eid)
    assert data["findings"]["confirmed"][0]["proof"][0]["quote_check"] == "matched"
    html = reports.render_report(data, "html")
    assert QUOTE in html and "Quote matched" in html and "Admin accounts" in html
    assert "verified" not in html.lower()
    markdown = reports.render_report(data, "markdown")
    assert "Admin accounts" in markdown and "Quote matched" in markdown
    open_items = {i["code"]: i for i in reports.report_checks(c, eid)["items"]}
    assert open_items["proof_without_baseline"]["level"] == "open"
    assert "quote_not_found" not in open_items


def test_a_report_never_quotes_a_proposal(work: Any) -> None:
    c, eid, todo, (proof, base, _) = work
    done = obl.record_attempt(c, eid, todo[0]["id"], attempt(), todo[0]["row_version"])
    obl.review_obligation(c, eid, done["id"], "accepted", "", done["row_version"])
    use = [{"evidence_id": proof, "role": "proof", "quote": QUOTE}]
    waiting = obl.submit_attempt_proposal(c, eid, todo[1]["id"], attempt(evidence=use))
    two = [
        {"evidence_id": proof, "role": "proof", "quote": "api/items?page=1"},
        {"evidence_id": base, "role": "baseline"},
    ]
    unreviewed = obl.record_attempt(
        c, eid, todo[2]["id"], attempt(evidence=two), todo[2]["row_version"]
    )
    links = [done["deciding_attempt_id"], waiting["attempt_id"], unreviewed["deciding_attempt_id"]]
    f = obl.create_finding(
        c, eid, obl.FindingInput(title="F", evidence_ids=[proof], attempt_ids=links)
    )
    obl.review_finding(c, eid, f["id"], "confirmed", "", f["row_version"])
    data = reports.report_data(c, eid)
    shown = data["findings"]["confirmed"][0]["proof"]
    assert {u["attempt_id"] for u in shown} == {unreviewed["deciding_attempt_id"]}
    assert {u["accepted"] for u in shown} == {False}
    assert QUOTE not in reports.render_report(data, "html")
    for fmt in ("html", "markdown"):
        assert "not accepted" in reports.render_report(data, fmt)


def test_a_quote_that_could_not_be_compared_is_named_before_sending(work: Any) -> None:
    c, eid, finding, _ = reported(work)
    c.conn.execute("DROP TRIGGER attempt_evidence_no_update")
    c.conn.execute(
        "UPDATE attempt_evidence SET quote = 'Authorization: [REDACTED:cookie:ffffffffffff]'"
        " WHERE quote IS NOT NULL"
    )
    item = {i["code"]: i for i in reports.report_checks(c, eid)["items"]}["quote_not_checked"]
    assert item["level"] == "open" and item["ids"] == [finding]


def test_a_changed_archive_cannot_claim_a_match(work: Any, tmp_path: Any) -> None:
    """The check runs on every read, so a stored quote that was changed is named."""
    c, eid, finding, _ = reported(work)
    c.conn.execute("DROP TRIGGER IF EXISTS attempt_evidence_no_update")
    c.conn.execute("UPDATE attempt_evidence SET quote = 'invented text' WHERE quote IS NOT NULL")
    item = {i["code"]: i for i in reports.report_checks(c, eid)["items"]}["quote_not_found"]
    assert item["level"] == "fix" and item["ids"] == [finding]
    assert "Quote not found" in reports.render_report(reports.report_data(c, eid), "html")
    out = tmp_path / "x.rticx"
    portability.export_engagement(c, eid, out)
    fresh = helpers.ctx(helpers.workspace("proof-restored"))
    portability.restore_archive(fresh, out)
    row = fresh.conn.execute(
        "SELECT role, quote FROM attempt_evidence WHERE quote IS NOT NULL"
    ).fetchone()
    assert tuple(row) == ("proof", "invented text")
    assert "quote_not_found" in {i["code"] for i in reports.report_checks(fresh, eid)["items"]}
