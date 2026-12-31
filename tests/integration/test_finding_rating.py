"""CVSS, CWE and editing on draft findings."""

from __future__ import annotations

from typing import Any

import pytest
from test_reports import engagement_with_work

from rtic.application import obligations as obl
from rtic.application import reports
from rtic.errors import Conflict, InvalidTransition, ValidationFailed

HIGH = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"  # 8.1


def draft(**kw: Any) -> tuple[Any, str, dict[str, Any]]:
    c, eid = engagement_with_work()
    return c, eid, obl.create_finding(c, eid, obl.FindingInput(title="Rated", **kw))


def test_the_vector_sets_score_and_severity() -> None:
    c, eid, f = draft(cvss_vector=HIGH, cwe_id="cwe-639")
    assert f["severity"] == "high" and f["cwe_id"] == "CWE-639"
    assert f["cvss"] == {
        "version": "3.1",
        "vector": HIGH,
        "score": 8.1,
        "severity": "high",
        "label": "CVSS-B",
    }
    [row] = [x for x in obl.list_findings(c, eid) if x["id"] == f["id"]]
    assert row["cvss"]["score"] == 8.1 and row["cwe_id"] == "CWE-639"


def test_another_severity_needs_a_reason() -> None:
    c, eid, _ = draft()
    given = {"title": "Low", "cvss_vector": HIGH, "severity": "low"}
    with pytest.raises(ValidationFailed, match="reason"):
        obl.create_finding(c, eid, obl.FindingInput(**given))
    f = obl.create_finding(c, eid, obl.FindingInput(**given, severity_basis="Test data only."))
    assert f["severity"] == "low" and f["cvss"]["severity"] == "high"


@pytest.mark.parametrize("bad", [{"cvss_vector": "CVSS:3.1/AV:N"}, {"cwe_id": "639; DROP"}])
def test_bad_ratings_are_refused(bad: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        draft(**bad)


def test_a_draft_can_be_edited_and_the_change_is_audited() -> None:
    c, eid, f = draft(description="old", cvss_vector=HIGH)
    new = obl.update_finding(
        c,
        eid,
        f["id"],
        obl.FindingUpdate(description="new Authorization: Bearer RTICFAKEtoken1234567890"),
        f["row_version"],
    )
    assert new["description"].startswith("new") and "RTICFAKE" not in new["description"]
    assert new["cvss"]["score"] == 8.1 and new["title"] == "Rated"
    ev = c.conn.execute(
        "SELECT detail FROM audit_event WHERE action = 'finding.update' AND subject_id = ?",
        (f["id"],),
    ).fetchone()
    assert "description" in ev[0] and "new" not in ev[0]
    with pytest.raises(Conflict):
        obl.update_finding(c, eid, f["id"], obl.FindingUpdate(title="x"), f["row_version"])
    cleared = obl.update_finding(
        c, eid, f["id"], obl.FindingUpdate(cvss_vector=None, severity=None), new["row_version"]
    )
    assert cleared["cvss"] is None and cleared["severity"] is None


def test_a_new_vector_moves_the_severity_that_followed_the_old_one() -> None:
    c, eid, f = draft(cvss_vector=HIGH)
    low = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
    f = obl.update_finding(c, eid, f["id"], obl.FindingUpdate(cvss_vector=low), f["row_version"])
    assert f["severity"] == f["cvss"]["severity"] == "low"


def test_reviewed_findings_cannot_be_edited() -> None:
    c, eid, f = draft()
    f = obl.review_finding(c, eid, f["id"], "rejected", "no", f["row_version"])
    with pytest.raises(InvalidTransition):
        obl.update_finding(c, eid, f["id"], obl.FindingUpdate(title="x"), f["row_version"])


def test_reports_show_score_version_and_weakness() -> None:
    c, eid = engagement_with_work()
    c.conn.execute(
        "UPDATE finding SET cvss_vector = ?, cwe_id = 'CWE-639' WHERE status = 'confirmed'", (HIGH,)
    )
    data = reports.report_data(c, eid)
    md = reports.render_report(data, "markdown")
    assert "8.1" in md and "3.1" in md and HIGH in md and "CWE-639" in md
    assert "cvss_vector" in reports.render_report(data, "csv-findings").splitlines()[0]
