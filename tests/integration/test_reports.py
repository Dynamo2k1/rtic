"""Reports (spec §13): required statements, honest categories, safe output, export controls."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import reports
from rtic.application.context import ServiceContext
from rtic.errors import Conflict, PermissionDenied, ValidationFailed

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
EVIL_TITLE = '=HYPERLINK("http://evil.test","open")'
EVIL_TEXT = "[click](http://evil.test) <img src=x onerror=alert(1)> | # not a heading"


def engagement_with_work() -> tuple[ServiceContext, str]:
    c = helpers.ctx(helpers.workspace("rep"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    items = obl.list_obligations(c, eng.id, filters={"applicability": "applicable"}, limit=100)[
        "items"
    ]
    evd = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    outcomes = ["issue_observed", "no_issue_observed", "inconclusive"]
    for item, outcome in zip(items[:3], outcomes, strict=True):
        o = obl.record_attempt(
            c,
            eng.id,
            item["id"],
            obl.AttemptInput.model_validate(
                {"outcome": outcome, "summary": "s", "evidence_ids": [evd]}
            ),
            item["row_version"],
        )
        obl.review_obligation(c, eng.id, o["id"], "accepted", "ok", o["row_version"])
    obl.set_execution(
        c, eng.id, items[3]["id"], "blocked", items[3]["row_version"], blocker="no test account"
    )
    att = obl.get_obligation(c, eng.id, items[0]["id"])["deciding_attempt_id"]
    f = obl.create_finding(
        c,
        eng.id,
        obl.FindingInput(
            title=EVIL_TITLE,
            description=EVIL_TEXT,
            severity="medium",
            severity_basis="operator judgment; no CVSS",
            attempt_ids=[att],
            evidence_ids=[evd],
        ),
    )
    obl.review_finding(c, eng.id, f["id"], "confirmed", "ok", f["row_version"])
    obl.create_finding(c, eng.id, obl.FindingInput(title="Draft idea"))
    return c, eng.id


def test_markdown_states_everything_required(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    out = tmp_path / "r.md"
    r = reports.write_report(c, eid, out, "markdown")
    assert out.stat().st_mode & 0o777 == 0o600 and r["bytes"] == out.stat().st_size
    md = out.read_text()
    for section in (
        "## Scope",
        "## Evidence sources",
        "## Exclusions",
        "## Coverage",
        "### Outcome breakdown",
        "## Findings",
        "## Definitions",
        "## Limitations",
    ):
        assert section in md, section
    assert "Generated `" in md and "SOW" in md and "admin.example.test" in md
    assert "Applicable (denominator)" in md and "not proof of security" in md
    for category in (
        "issue\\_observed",
        "no\\_issue\\_observed",
        "inconclusive",
        "not\\_assessed",
        "unknown\\_applicability",
    ):
        assert category in md, category
    assert "Unconfirmed draft findings (not findings until a human confirms them): 1" in md
    assert "no test account" in md  # blocked reason visible
    # Untrusted and authored text cannot turn into links, HTML or structure.
    assert "<img" not in md and "&lt;img" in md
    assert "[click](" not in md.replace("\\[click\\](", "") and "\\[click\\](" in md
    assert "\n# not a heading" not in md


def test_breakdown_keeps_categories_apart() -> None:
    c, eid = engagement_with_work()
    d = reports.report_data(c, eid)
    b = d["outcome_breakdown"]
    assert (b["issue_observed"], b["no_issue_observed"], b["inconclusive"]) == (1, 1, 1)
    assert b["not_assessed"] == d["coverage"]["applicable"] - 3
    assert b["unknown_applicability"] == d["coverage"]["counts"]["unknown_applicability"]
    assert d["attention"]["blocked"]["total"] == 1
    assert (
        len(d["findings"]["confirmed"]) == 1
        and d["findings"]["unconfirmed"][0]["title"] == "Draft idea"
    )


def test_csv_exports_are_spreadsheet_safe(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    reports.write_report(c, eid, tmp_path / "f.csv", "csv-findings")
    rows = list(csv.reader(io.StringIO((tmp_path / "f.csv").read_text(), newline="")))
    assert rows[0] == list(reports.FINDING_COLUMNS)
    titles = [r[2] for r in rows[1:]]
    assert "'" + EVIL_TITLE in titles and EVIL_TITLE not in titles
    reports.write_report(c, eid, tmp_path / "o.csv", "csv-obligations")
    orow = list(csv.reader(io.StringIO((tmp_path / "o.csv").read_text(), newline="")))
    assert orow[0] == list(reports.MATRIX_COLUMNS)
    n = c.conn.execute("SELECT count(*) FROM assessment_obligation").fetchone()[0]
    assert len(orow) == n + 1
    for r in orow[1:]:
        assert not any(cell.startswith(("=", "+", "-", "@")) for cell in r)


def test_json_report_is_complete(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    reports.write_report(c, eid, tmp_path / "r.json", "json")
    d = json.loads((tmp_path / "r.json").read_text())
    assert d["report_format"] == "rtic-report/1"
    assert (
        len(d["obligations"])
        == c.conn.execute("SELECT count(*) FROM assessment_obligation").fetchone()[0]
    )
    assert not any(k.startswith("_") for k in d)


def test_reports_are_human_only_audited_and_never_overwrite(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    agent = helpers.ctx(c.paths, "agent:claude-code")
    with pytest.raises(PermissionDenied):
        reports.write_report(agent, eid, tmp_path / "a.md", "markdown")
    assert not (tmp_path / "a.md").exists()
    out = tmp_path / "r.md"
    reports.write_report(c, eid, out, "markdown")
    with pytest.raises(Conflict):
        reports.write_report(c, eid, out, "markdown")
    reports.write_report(c, eid, out, "markdown", overwrite=True)
    with pytest.raises(ValidationFailed):
        reports.write_report(c, eid, tmp_path / "x", "pdf")
    n = c.conn.execute(
        "SELECT count(*) FROM audit_event WHERE action = 'report.write' AND outcome = 'success'"
    ).fetchone()[0]
    assert n == 2


def test_reports_contain_no_plaintext_secrets(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    for fmt, name in (("markdown", "r.md"), ("json", "r.json"), ("csv-obligations", "o.csv")):
        reports.write_report(c, eid, tmp_path / name, fmt)
        assert "rticfake" not in (tmp_path / name).read_text().lower(), fmt


def test_empty_engagement_report_says_not_available(tmp_path: Path) -> None:
    c = helpers.ctx(helpers.workspace("rep-empty"))
    eng = helpers.engagement(c)
    reports.write_report(c, eng.id, tmp_path / "e.md", "markdown")
    md = (tmp_path / "e.md").read_text()
    assert "No approved scope" in md and "not available" in md and "No imports." in md
