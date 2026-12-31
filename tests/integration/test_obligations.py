"""Phase 3 exit gate: lifecycle invariants, honest coverage (spec §8 example), review rules."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.domain.clock import utcnow
from rtic.domain.models import Engagement
from rtic.errors import Conflict, InvalidTransition, NotFound, PermissionDenied, ValidationFailed

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"


def base(tmp_path: Path | None = None) -> tuple[ServiceContext, Engagement]:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    return c, eng


def with_plan() -> tuple[ServiceContext, Engagement, dict[str, Any]]:
    c, eng = base()
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    summary = obl.generate_plan(c, eng.id, "web-api")
    return c, eng, summary


def first(c: ServiceContext, eng: Engagement, **filters: str) -> dict[str, Any]:
    control = filters.pop("control", None)
    return obl.list_obligations(c, eng.id, filters=filters, control_id=control)["items"][0]


def evidence_ids(c: ServiceContext, n: int = 1) -> list[str]:
    return [
        r[0] for r in c.conn.execute("SELECT id FROM evidence_artifact ORDER BY id LIMIT ?", (n,))
    ]


def attempt(outcome: str, ev: list[str] | None = None, **kw: Any) -> obl.AttemptInput:
    return obl.AttemptInput.model_validate(
        {"outcome": outcome, "summary": "synthetic attempt", "evidence_ids": ev or [], **kw}
    )


# ------------------------------------------------------------------ plan


def test_plan_generation_is_explained_and_idempotent() -> None:
    c, eng, s = with_plan()
    # 9 inventoried operations (the 192.0.2.10 entry is out of this scope and was quarantined);
    # the ambiguous-path one is needs_review and excluded: 8 x 8 controls.
    assert s["operations_considered"] == 9
    assert s["operations_excluded"] == {"scope:needs_review": 1}
    assert s["created"] == 64 and sum(s["by_applicability"].values()) == 64
    assert s["contexts"] == ["default"]
    again = obl.generate_plan(c, eng.id, "web-api")
    assert again["created"] == 0 and again["already_existing"] == 64
    gql = first(c, eng, control="WEBAPI-GRAPHQL-EXPOSURE", applicability="not_applicable")
    assert gql["na_reason"] == "not a GraphQL operation"
    full = obl.get_obligation(c, eng.id, gql["id"])
    assert full["history"][0]["dimension"] == "applicability"
    assert "not mean the subject is secure" in full["note"]


def test_plan_requires_authorizing_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    obl.install_builtin(c, "web-api")
    with pytest.raises(ValidationFailed, match="approved scope"):
        obl.generate_plan(c, eng.id, "web-api")
    soon = (utcnow() + timedelta(days=1)).isoformat()
    helpers.approved_scope(c, eng, expires_at=soon)
    monkeypatch.setattr(obl, "utcnow", lambda: utcnow() + timedelta(days=2))
    with pytest.raises(ValidationFailed, match="expired"):
        obl.generate_plan(c, eng.id, "web-api")


def test_role_contexts_multiply_obligations() -> None:
    c, eng = base()
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    for label in ("role:anonymous", "role:user"):
        obl.create_context(c, eng.id, obl.CreateContext(label=label))
    s = obl.generate_plan(c, eng.id, "web-api")
    assert s["created"] == 128 and s["contexts"] == ["role:anonymous", "role:user"]


def test_context_description_is_scrubbed() -> None:
    c, eng = base()
    r = obl.create_context(
        c,
        eng.id,
        obl.CreateContext(label="role:admin", description="admin account, password=RTICFAKE-ctx"),
    )
    assert "RTICFAKE" not in r["description"]


def test_pack_versions_are_immutable_and_never_overwrite(tmp_path: Path) -> None:
    c, eng, _ = with_plan()
    assert obl.install_builtin(c, "web-api")["installed"] is False
    raw = json.loads(
        (Path(obl.__file__).parents[1] / "methodology" / "packs" / "web-api-0.2.0.json").read_text()
    )
    raw["controls"][0]["title"] = "changed"
    with pytest.raises(Conflict):
        obl.install_pack(c, json.dumps(raw).encode())
    raw["version"] = "0.3.0"
    assert obl.install_pack(c, json.dumps(raw).encode())["installed"]
    before = c.conn.execute("SELECT count(*) FROM assessment_obligation").fetchone()[0]
    s = obl.generate_plan(c, eng.id, "web-api@0.3.0")
    assert (s["created"], s["kept_from_other_versions"]) == (0, 64)  # ADR-0015
    s = obl.generate_plan(c, eng.id, "web-api@0.3.0", reassess=True)
    assert s["created"] == 64  # on request: new obligations next to the untouched old ones
    assert c.conn.execute("SELECT count(*) FROM assessment_obligation").fetchone()[0] == before + 64
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        c.conn.execute("UPDATE control_pack SET title = 'x'")


# ------------------------------------------------------------------ lifecycle


def test_lifecycle_rules() -> None:
    c, eng, _ = with_plan()
    o = first(c, eng, control="WEBAPI-ERROR-HANDLING")
    with pytest.raises(InvalidTransition, match="attempt"):
        obl.set_execution(c, eng.id, o["id"], "completed", o["row_version"])
    with pytest.raises(ValidationFailed, match="blocker"):
        obl.set_execution(c, eng.id, o["id"], "blocked", o["row_version"])
    o = obl.set_execution(
        c,
        eng.id,
        o["id"],
        "blocked",
        o["row_version"],
        blocker="test account not yet provisioned",
        next_review_at="2026-12-05",
    )
    assert o["blocker"] and o["next_review_at"].startswith("2026-12-05")
    with pytest.raises(Conflict):
        obl.set_execution(c, eng.id, o["id"], "planned", o["row_version"] - 1)
    o = obl.set_execution(c, eng.id, o["id"], "in_progress", o["row_version"])
    assert o["blocker"] == "" and o["next_review_at"] is None
    o = obl.record_attempt(
        c, eng.id, o["id"], attempt("no_issue_observed", evidence_ids(c)), o["row_version"]
    )
    assert (o["execution"], o["outcome"], o["review"]) == (
        "completed",
        "no_issue_observed",
        "unreviewed",
    )
    with pytest.raises(ValidationFailed, match="reason"):
        obl.set_execution(c, eng.id, o["id"], "in_progress", o["row_version"])
    o = obl.set_execution(
        c, eng.id, o["id"], "in_progress", o["row_version"], reason="new information"
    )
    assert o["outcome"] == "unset" and o["attempts"] == 1  # attempt history retained
    o = obl.record_attempt(
        c, eng.id, o["id"], attempt("inconclusive", limitations="rate limited"), o["row_version"]
    )
    full = obl.get_obligation(c, eng.id, o["id"])
    assert [a["outcome"] for a in full["attempt_records"]] == ["no_issue_observed", "inconclusive"]
    dims = [h["dimension"] for h in full["history"]]
    assert dims.count("execution") >= 5 and "outcome" in dims


def test_not_applicable_requires_reason_and_blocks_attempts() -> None:
    c, eng, _ = with_plan()
    o = first(c, eng, control="WEBAPI-ERROR-HANDLING")
    with pytest.raises(ValidationFailed, match="reason"):
        obl.set_applicability(c, eng.id, o["id"], "not_applicable", "  ", o["row_version"])
    o = obl.set_applicability(
        c, eng.id, o["id"], "not_applicable", "static health endpoint", o["row_version"]
    )
    assert o["na_reason"] == "static health endpoint" and o["applicability_source"] == "human"
    with pytest.raises(InvalidTransition):
        obl.record_attempt(c, eng.id, o["id"], attempt("no_issue_observed"), o["row_version"])
    o = obl.review_obligation(c, eng.id, o["id"], "accepted", "agreed", o["row_version"])
    assert o["review"] == "accepted"


def test_cancelled_obligation_refuses_attempts() -> None:
    c, eng, _ = with_plan()
    o = first(c, eng, control="WEBAPI-ERROR-HANDLING")
    o = obl.set_execution(c, eng.id, o["id"], "cancelled", o["row_version"])
    with pytest.raises(InvalidTransition):
        obl.record_attempt(c, eng.id, o["id"], attempt("no_issue_observed"), o["row_version"])


def test_review_rules() -> None:
    c, eng, _ = with_plan()
    o = first(c, eng, control="WEBAPI-ERROR-HANDLING")
    with pytest.raises(InvalidTransition, match="completed"):
        obl.review_obligation(c, eng.id, o["id"], "accepted", "", o["row_version"])
    o = obl.record_attempt(
        c, eng.id, o["id"], attempt("issue_observed", evidence_ids(c)), o["row_version"]
    )
    with pytest.raises(ValidationFailed, match="note"):
        obl.review_obligation(c, eng.id, o["id"], "disputed", "", o["row_version"])
    o = obl.review_obligation(c, eng.id, o["id"], "accepted", "", o["row_version"])
    # A new attempt resets review: an old acceptance never silently covers new work.
    o = obl.record_attempt(
        c, eng.id, o["id"], attempt("no_issue_observed", retest=True), o["row_version"]
    )
    assert o["review"] == "unreviewed" and o["freshness"] == "retested"


def test_db_invariants_hold_without_the_service() -> None:
    c, eng, _ = with_plan()
    # An applicable obligation, chosen explicitly: IDs created in the same millisecond sort
    # randomly, and a not-applicable one may legitimately carry a review decision (see below).
    # Picking "the first" without a filter made this test fail about 1 run in 6.
    o = first(c, eng, applicability="applicable")
    for sql in (
        "UPDATE assessment_obligation SET execution = 'completed' WHERE id = ?",
        "UPDATE assessment_obligation SET execution = 'blocked' WHERE id = ?",
        "UPDATE assessment_obligation SET applicability = 'not_applicable', na_reason = ''"
        " WHERE id = ?",
        "UPDATE assessment_obligation SET review = 'accepted' WHERE id = ?",
    ):
        with pytest.raises(sqlite3.IntegrityError):
            c.conn.execute(sql, (o["id"],))
    o2 = obl.record_attempt(c, eng.id, o["id"], attempt("inconclusive"), o["row_version"])
    att = obl.get_obligation(c, eng.id, o2["id"])["attempt_records"][0]["id"]
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        c.conn.execute("UPDATE attempt SET outcome = 'no_issue_observed' WHERE id = ?", (att,))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        c.conn.execute("DELETE FROM obligation_event")
    # By design, a not-applicable decision can itself be reviewed without any execution.
    na = first(c, eng, applicability="not_applicable")
    c.conn.execute("UPDATE assessment_obligation SET review = 'accepted' WHERE id = ?", (na["id"],))


# ------------------------------------------------------------------ agents and findings


def test_agent_proposals_need_human_acceptance() -> None:
    c, eng, _ = with_plan()
    agent = helpers.ctx(c.paths, "agent:claude-code")
    o = first(c, eng, control="WEBAPI-ERROR-HANDLING")
    with pytest.raises(PermissionDenied):
        obl.record_attempt(agent, eng.id, o["id"], attempt("no_issue_observed"), o["row_version"])
    p = obl.submit_attempt_proposal(
        agent, eng.id, o["id"], attempt("no_issue_observed", evidence_ids(c))
    )
    unchanged = obl.list_obligations(
        c, eng.id, subject_id=o["subject_id"], control_id="WEBAPI-ERROR-HANDLING"
    )["items"][0]
    assert unchanged["execution"] == "not_assessed" and unchanged["row_version"] == o["row_version"]
    with pytest.raises(PermissionDenied):
        obl.accept_attempt_proposal(agent, eng.id, p["attempt_id"], o["row_version"])
    with pytest.raises(PermissionDenied):
        obl.review_obligation(agent, eng.id, o["id"], "accepted", "", o["row_version"])
    done = obl.accept_attempt_proposal(c, eng.id, p["attempt_id"], o["row_version"])
    assert done["execution"] == "completed" and done["review"] == "unreviewed"
    recs = obl.get_obligation(c, eng.id, o["id"])["attempt_records"]
    assert {(r["status"], r["source"]) for r in recs} == {
        ("proposed", "ai_suggestion"),
        ("recorded", "ai_suggestion"),
    }
    with pytest.raises(Conflict):
        obl.accept_attempt_proposal(c, eng.id, p["attempt_id"], done["row_version"])


def test_finding_confirmation_requires_reviewed_evidence() -> None:
    c, eng, _ = with_plan()
    agent = helpers.ctx(c.paths, "agent:codex")
    ev = evidence_ids(c, 2)
    o = first(c, eng, control="WEBAPI-AUTHZ-FUNCTION", applicability="applicable")
    o = obl.record_attempt(c, eng.id, o["id"], attempt("issue_observed", ev[:1]), o["row_version"])
    att = obl.get_obligation(c, eng.id, o["id"])["deciding_attempt_id"]

    draft = obl.create_finding(
        agent,
        eng.id,
        obl.FindingInput(
            title="Synthetic function-level authorization issue",
            attempt_ids=[att],
            evidence_ids=ev[:1],
        ),
    )
    assert draft["status"] == "draft" and draft["source"] == "ai_suggestion"
    with pytest.raises(PermissionDenied):
        obl.review_finding(agent, eng.id, draft["id"], "confirmed", "", draft["row_version"])
    with pytest.raises(ValidationFailed, match="review is accepted"):
        obl.review_finding(c, eng.id, draft["id"], "confirmed", "", draft["row_version"])
    obl.review_obligation(c, eng.id, o["id"], "accepted", "reproduced", o["row_version"])
    confirmed = obl.review_finding(c, eng.id, draft["id"], "confirmed", "ok", draft["row_version"])
    assert confirmed["status"] == "confirmed" and confirmed["reviewed_by"] == c.actor.id

    bare = obl.create_finding(c, eng.id, obl.FindingInput(title="No evidence"))
    with pytest.raises(ValidationFailed, match="supporting evidence"):
        obl.review_finding(c, eng.id, bare["id"], "confirmed", "", bare["row_version"])
    with pytest.raises(ValidationFailed, match="note"):
        obl.review_finding(c, eng.id, bare["id"], "rejected", "", bare["row_version"])
    rejected = obl.review_finding(
        c, eng.id, bare["id"], "rejected", "not reproducible", bare["row_version"]
    )
    assert rejected["status"] == "rejected"


def test_evidence_from_other_engagement_rejected() -> None:
    c, a, _ = with_plan()
    b = helpers.engagement(c, name="B")
    helpers.approved_scope(c, b, includes=("*.example.test",), excludes=())
    imp.import_file(c, b.id, FIXTURES / "inventory.json", adapter="inventory-json")
    foreign = c.conn.execute(
        "SELECT id FROM evidence_artifact WHERE engagement_id = ?", (b.id,)
    ).fetchone()[0]
    o = first(c, a, control="WEBAPI-ERROR-HANDLING")
    with pytest.raises(NotFound):
        obl.record_attempt(
            c, a.id, o["id"], attempt("no_issue_observed", [foreign]), o["row_version"]
        )
    with pytest.raises(NotFound):
        obl.get_obligation(c, b.id, o["id"])


# ------------------------------------------------------------------ coverage

TEST_PACK = {
    "schema_version": 1,
    "pack_id": "coverage-test",
    "version": "1.0.0",
    "title": "t",
    "maturity": "experimental",
    "controls": [
        {
            "control_id": "TEST-ONE",
            "title": "t",
            "objective": "o",
            "subject": "operation",
            "applicability": {
                "default": {"result": "applicable", "because": "default"},
                "rules": [
                    {
                        "when": {"path_keyword": ["undetermined"]},
                        "result": "unknown",
                        "because": "keyword",
                    }
                ],
            },
        }
    ],
}


def test_spec_coverage_example(tmp_path: Path) -> None:
    """100 applicable; 60 completed; 45 current, reviewed, conclusive; 20 unknown (spec §8)."""
    c, eng = base()
    rows = [{"url": f"https://app.example.test/r/{i}"} for i in range(100)]
    rows += [{"url": f"https://app.example.test/undetermined/{i}"} for i in range(20)]
    inv = tmp_path / "inv.json"
    inv.write_text(json.dumps(rows))
    imp.import_file(c, eng.id, inv, adapter="inventory-json")
    obl.install_pack(c, json.dumps(TEST_PACK).encode())
    assert obl.generate_plan(c, eng.id, "coverage-test")["by_applicability"] == {
        "unknown": 20,
        "applicable": 100,
        "not_applicable": 0,
    }

    applicable = obl.list_obligations(
        c, eng.id, filters={"applicability": "applicable"}, limit=200
    )["items"]
    ev = {
        r[0]: r[1]
        for r in c.conn.execute(
            "SELECT rs.subject_id, rs2.subject_id FROM record_subject rs JOIN record_subject rs2"
            " ON rs2.source_record_id = rs.source_record_id AND rs2.subject_type = 'evidence'"
            " WHERE rs.subject_type = 'operation'"
        )
    }

    def complete(o: dict[str, Any], outcome: str, with_ev: bool, review: str | None) -> None:
        cur = obl.record_attempt(
            c,
            eng.id,
            o["id"],
            attempt(outcome, [ev[o["subject_id"]]] if with_ev else []),
            o["row_version"],
        )
        if review:
            obl.review_obligation(c, eng.id, o["id"], review, "ok", cur["row_version"])

    for o in applicable[:45]:  # counted: conclusive + evidence + accepted + current
        complete(
            o,
            "no_issue_observed" if int(o["path"].rsplit("/", 1)[1]) % 2 else "issue_observed",
            True,
            "accepted",
        )
    for o in applicable[45:50]:
        complete(o, "inconclusive", True, "accepted")  # not conclusive
    for o in applicable[50:55]:
        complete(o, "no_issue_observed", False, "accepted")  # no evidence
    for o in applicable[55:60]:
        complete(o, "no_issue_observed", True, None)  # unreviewed
    for o in applicable[60:65]:
        obl.set_execution(c, eng.id, o["id"], "blocked", o["row_version"], blocker="waiting")
    for o in applicable[65:68]:
        obl.set_execution(c, eng.id, o["id"], "cancelled", o["row_version"])

    cov = obl.coverage(c, eng.id)
    assert cov["applicable"] == 100
    assert cov["execution_completion"] == {
        "numerator": 60,
        "denominator": 100,
        "value": 0.6,
        "display": "60.0%",
    }
    assert cov["evidence_reviewed_coverage"]["numerator"] == 45
    assert cov["evidence_reviewed_coverage"]["display"] == "45.0%"
    counts = cov["counts"]
    assert counts["unknown_applicability"] == 20
    assert counts["blocked"] == 5 and counts["cancelled"] == 3 and counts["incomplete"] == 40
    assert counts["inconclusive"] == 5 and counts["completed_without_evidence"] == 5
    assert counts["completed_unreviewed"] == 5
    assert cov["discovery_completeness"] == "unknown"
    assert "score" not in json.dumps(cov).lower()

    # Stale accepted results drop out of current reviewed coverage (and stay counted as stale).
    c.conn.execute(
        f"UPDATE assessment_obligation SET freshness = 'stale' WHERE id IN ({','.join('?' * 3)})",
        [o["id"] for o in applicable[:3]],
    )
    cov2 = obl.coverage(c, eng.id)
    assert cov2["evidence_reviewed_coverage"]["numerator"] == 42
    assert cov2["execution_completion"]["numerator"] == 60
    assert cov2["counts"]["stale"] == 3


def test_zero_denominator_is_not_available() -> None:
    c, eng = base()
    cov = obl.coverage(c, eng.id)
    assert cov["execution_completion"]["display"] == "not available"
    assert cov["execution_completion"]["value"] is None
    assert cov["evidence_reviewed_coverage"]["display"] == "not available"


def test_coverage_sets_match_counts() -> None:
    """Every displayed coverage number links to exactly the obligations it counts."""
    import test_reports

    c, eid = test_reports.engagement_with_work()
    cov = obl.coverage(c, eid)

    def size(name: str) -> int:
        total, after = 0, None
        while True:
            page = obl.list_obligations(c, eid, coverage_set=name, after=after, limit=200)
            total += len(page["items"])
            after = page["next_cursor"]
            if after is None:
                return total

    assert size("applicable") == cov["applicable"]
    assert size("completed") == cov["execution_completion"]["numerator"]
    assert size("reviewed") == cov["evidence_reviewed_coverage"]["numerator"]
    for name, count in cov["counts"].items():
        assert size(name) == count, name
    assert cov["evidence_reviewed_coverage"]["numerator"] > 0  # the set is exercised
    with pytest.raises(ValidationFailed):
        obl.list_obligations(c, eid, coverage_set="bogus")
