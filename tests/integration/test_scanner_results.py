"""Scanner results: a layer between evidence and findings (ADR-0016)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_reports import engagement_with_work

import helpers
from rtic.application import briefing, inventory, reports
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scanner_results as sr
from rtic.application.context import ServiceContext
from rtic.application.watch import detect_format
from rtic.domain.ids import new_id
from rtic.errors import Conflict, PermissionDenied, ValidationFailed
from rtic.evidence.redaction import Redactor
from rtic.ingestion.base import RejectedRow
from rtic.ingestion.nuclei import NucleiAdapter
from rtic.reporting import archive

FIX = Path(__file__).parents[2] / "fixtures" / "synthetic" / "nuclei-a.jsonl"


def scanned() -> tuple[ServiceContext, str, dict[str, Any]]:
    c, eid = engagement_with_work()
    return c, eid, imp.import_file(c, eid, FIX, adapter="nuclei")


def rows_of() -> list[dict[str, Any]]:
    return [json.loads(x) for x in FIX.read_text().splitlines()]


def write(tmp_path: Path, rows: list[dict[str, Any]], name: str = "scan.jsonl") -> Path:
    p = tmp_path / name
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return p


def by_rule(c: ServiceContext, eid: str) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for r in sr.list_results(c, eid, limit=100)["items"]:
        out.setdefault(r["rule_id"], []).append(r)
    return out


# ------------------------------------------------------------------ import


def test_results_are_stored_apart_from_findings() -> None:
    c, eid, s = scanned()
    findings = len(obl.list_findings(c, eid))
    got = by_rule(c, eid)
    assert {k: len(v) for k, v in got.items()} == {
        "exposed-config": 1,
        "missing-headers": 2,  # two matchers are two results
        "reflected-value": 1,  # two payloads on one parameter are one result
        "old-style": 1,
    }
    assert s["new"]["scanner_result"] == 5 and s["quarantined"] == 1
    assert findings == len(obl.list_findings(c, eid)) == 2  # from the fixture, none from the scan
    r = got["exposed-config"][0]
    assert (r["tool"], r["severity"], r["status"]) == ("nuclei", "high", "new")
    assert r["cvss"]["score"] == 7.5 and r["cwe_id"] == "CWE-200"
    assert r["interface_id"].startswith("ifc_")
    assert got["old-style"][0]["severity"] == "low"


def test_a_non_match_is_never_a_result() -> None:
    c, eid, s = scanned()
    assert "not-matched" not in by_rule(c, eid)
    assert any("did not match" in w for w in s["warnings"])


def test_no_secret_or_raw_traffic_is_stored() -> None:
    c, _, _ = scanned()
    dump = "\n".join(c.conn.iterdump())
    assert "RTICFAKE" not in dump
    assert "/home/operator" not in dump


def test_rows_with_the_same_identity_are_counted_and_reported() -> None:
    c, eid, s = scanned()
    r = by_rule(c, eid)["reflected-value"][0]
    full = sr.get_result(c, eid, r["id"])
    assert len(full["sightings"]) == 2 and len(full["evidence"]) == 2  # both rows are kept
    assert any("1 row(s) describe a result" in w for w in s["warnings"])


def test_the_match_is_explained() -> None:
    c, eid, _ = scanned()
    r = sr.get_result(c, eid, by_rule(c, eid)["reflected-value"][0]["id"])
    assert r["recipe"] == "nuclei/1"
    assert r["fingerprint_fields"] == {
        "rule": "reflected-value",
        "matcher": "",
        "target": "https://app.example.test:443/api/search",
        "parameters": ["q"],
    }


def test_links_to_an_operation_already_known(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    row = {**rows_of()[4], "matched-at": "https://app.example.test/api/items?page=9"}
    imp.import_file(c, eid, write(tmp_path, [row]), adapter="nuclei")
    [r] = by_rule(c, eid)["reflected-value"]
    op = inventory.get_record(c, eid, r["operation_id"])["record"]
    assert (op["method"], op["path"]) == ("GET", "/api/items")
    assert "operation" not in imp.list_batches(c, eid)[-1]["new"]


# ------------------------------------------------------------------ importing again


def test_a_partial_scan_closes_nothing(tmp_path: Path) -> None:
    c, eid, _ = scanned()
    only = [r for r in rows_of() if r.get("template-id") == "exposed-config"]
    only[0]["info"]["severity"] = "critical"
    only[0]["timestamp"] = "2026-12-09T10:00:00Z"
    s = imp.import_file(c, eid, write(tmp_path, only), adapter="nuclei")
    assert s["new"].get("scanner_result", 0) == 0
    got = by_rule(c, eid)
    assert all(r["status"] == "new" for rs in got.values() for r in rs)
    assert got["exposed-config"][0]["severity"] == "critical"
    assert got["exposed-config"][0]["in_latest_import"] is True
    assert got["old-style"][0]["in_latest_import"] is False
    seen = sr.get_result(c, eid, got["exposed-config"][0]["id"])["sightings"]
    assert [x["severity"] for x in seen] == ["high", "critical"]
    missing = sr.list_results(c, eid, latest=False, limit=100)["items"]
    assert {r["rule_id"] for r in missing} == set(got) - {"exposed-config"}


def test_a_dismissed_result_stays_dismissed_and_says_it_was_seen_again(tmp_path: Path) -> None:
    c, eid, _ = scanned()
    r = by_rule(c, eid)["exposed-config"][0]
    with pytest.raises(ValidationFailed, match="reason"):
        sr.dismiss(c, eid, [r["id"]], " ")
    sr.dismiss(c, eid, [r["id"]], "The file is meant to be public.")
    assert sr.get_result(c, eid, r["id"])["seen_since_decision"] is False
    again = [x for x in rows_of() if x.get("template-id") == "exposed-config"]
    again[0]["timestamp"] = "2026-12-10T10:00:00Z"
    imp.import_file(c, eid, write(tmp_path, again), adapter="nuclei")
    now = sr.get_result(c, eid, r["id"])
    assert now["status"] == "dismissed" and now["seen_since_decision"] is True
    sr.reopen(c, eid, [r["id"]])
    assert sr.get_result(c, eid, r["id"])["status"] == "new"


# ------------------------------------------------------------------ decisions


def test_promotion_makes_a_draft_that_still_needs_a_tested_issue() -> None:
    c, eid, _ = scanned()
    r = by_rule(c, eid)["exposed-config"][0]
    f = sr.promote(c, eid, [r["id"]])
    assert f["status"] == "draft" and f["title"] == "Exposed Configuration File"
    assert f["cvss"]["score"] == 7.5 and f["cwe_id"] == "CWE-200" and f["severity"] == "high"
    types = {lk["link_type"] for lk in f["links"]}
    assert types == {"scanner_result", "supporting_evidence"}
    after = sr.get_result(c, eid, r["id"])
    assert after["status"] == "promoted" and after["findings"] == [f["id"]]
    with pytest.raises(ValidationFailed, match="cannot be confirmed"):
        obl.review_finding(c, eid, f["id"], "confirmed", "", f["row_version"])
    with pytest.raises(Conflict):
        sr.promote(c, eid, [r["id"]])
    with pytest.raises(Conflict):
        sr.dismiss(c, eid, [r["id"]], "no")


def test_several_results_make_one_finding_and_batches_are_all_or_nothing() -> None:
    c, eid, _ = scanned()
    both = [r["id"] for r in by_rule(c, eid)["missing-headers"]]
    f = sr.promote(c, eid, both)
    assert sum(lk["link_type"] == "scanner_result" for lk in f["links"]) == 2
    other = by_rule(c, eid)["old-style"][0]["id"]
    with pytest.raises(Conflict):
        sr.dismiss(c, eid, [other, both[0]], "x")
    assert sr.get_result(c, eid, other)["status"] == "new"


def test_agents_read_but_never_decide() -> None:
    c, eid, _ = scanned()
    agent = helpers.ctx(c.paths, "agent:x")
    r = sr.list_results(agent, eid)["items"][0]
    for act in (
        lambda: sr.dismiss(agent, eid, [r["id"]], "x"),
        lambda: sr.promote(agent, eid, [r["id"]]),
        lambda: sr.reopen(agent, eid, [r["id"]]),
    ):
        with pytest.raises(PermissionDenied):
            act()


# ------------------------------------------------------------------ everything around it


def test_reports_and_brief_keep_results_apart() -> None:
    c, eid, _ = scanned()
    data = reports.report_data(c, eid)
    assert data["scanner_results"]["by_status"]["new"] == 5
    md = reports.render_report(data, "markdown")
    assert "not findings" in md and "Exposed Configuration File" not in md
    brief = briefing.engagement_brief(c, eid)
    first = brief["attention"]["scanner_results"][0]
    assert first["severity"] == "high"  # the most severe first


def test_archive_round_trip_keeps_results(tmp_path: Path) -> None:
    c, eid, _ = scanned()
    r = by_rule(c, eid)["exposed-config"][0]
    sr.promote(c, eid, [r["id"]])
    data = archive.collect(c.conn, eid)
    assert len(data["scanner_result"]) == 5 and len(data["scanner_sighting"]) == 6


def test_search_finds_results_after_a_rebuild() -> None:
    c, eid, _ = scanned()
    before = {h["subject_id"] for h in inventory.search(c, eid, "Exposed")["items"]}
    inventory.rebuild_search_index(c, eid)
    after = {h["subject_id"] for h in inventory.search(c, eid, "Exposed")["items"]}
    assert before == after and any(x.startswith("res_") for x in after)


# ------------------------------------------------------------------ parser


def test_array_and_bad_rows() -> None:
    rows = rows_of()
    assert len(list(NucleiAdapter().parse(json.dumps(rows).encode()))) == 7
    mixed = b'{"template-id": 5}\nnot json\n[1]\n' + json.dumps(rows[0]).encode()
    out = list(NucleiAdapter().parse(mixed))
    assert sum(isinstance(x, RejectedRow) for x in out) == 3 and len(out) == 4


@pytest.mark.parametrize("data", [b"", b"  \n", b"[]"])
def test_an_empty_file_is_refused_with_a_reason(data: bytes) -> None:
    with pytest.raises(ValueError, match="no results"):
        list(NucleiAdapter().parse(data))


def test_extracted_values_are_only_counted() -> None:
    c, eid, _ = scanned()
    r = sr.get_result(c, eid, by_rule(c, eid)["exposed-config"][0]["id"])
    ev = inventory.get_record(c, eid, r["evidence"][0])["record"]["content"]
    assert ev["result"]["extracted_values"]["count"] == 1
    assert Redactor(b"k" * 32).scrub_text(json.dumps(ev)) == json.dumps(ev)


def test_the_watch_folder_recognizes_nuclei_files(tmp_path: Path) -> None:
    line = FIX.read_bytes()[:4096]
    assert detect_format(tmp_path / "a.jsonl", line) == "nuclei"
    assert detect_format(tmp_path / "a.json", b"[\n" + line) == "nuclei"
    assert detect_format(tmp_path / "a.json", b'[{"url": "https://a.example.test"}]') != "nuclei"


def test_pages_follow_severity_without_gaps() -> None:
    c, eid, _ = scanned()
    everything = [r["id"] for r in sr.list_results(c, eid, limit=100)["items"]]
    paged: list[str] = []
    after = None
    while True:
        page = sr.list_results(c, eid, limit=2, after=after)
        paged += [r["id"] for r in page["items"]]
        after = page["next_cursor"]
        if after is None:
            break
    assert paged == everything and len(paged) == 5


def test_one_draft_can_hold_a_full_batch_of_long_results(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    base = rows_of()[4]
    info = {**base["info"], "name": "N" * 900, "description": "d" * 9000}
    rows = [
        {**base, "info": info, "matched-at": f"https://app.example.test/{i}/{'a' * 1900}"}
        for i in range(sr.MAX_BATCH)
    ]
    imp.import_file(c, eid, write(tmp_path, rows), adapter="nuclei")
    ids = [r["id"] for r in sr.list_results(c, eid, limit=200)["items"]]
    assert len(ids) == sr.MAX_BATCH
    f = sr.promote(c, eid, ids)
    assert len([x for x in f["links"] if x["link_type"] == "scanner_result"]) == sr.MAX_BATCH
    assert f"and {sr.MAX_BATCH - sr.MAX_PLACES} more" in f["description"]


def test_text_from_the_scanner_is_redacted_like_unparsed_text(tmp_path: Path) -> None:
    """Template text can quote a login or a header; pattern checks alone would miss these."""
    c, eid = engagement_with_work()
    base = rows_of()[4]
    leak = "password=RTICFAKEpw1 and\nAuthorization: Bearer RTICFAKEtok2\nCookie: a=RTICFAKEck3"
    info = {
        **base["info"],
        "name": "Login with password=RTICFAKEpw4",
        "description": leak,
        "remediation": leak,
        "impact": leak,
        "reference": ["https://docs.example.test/?token=RTICFAKEref5"],
        "tags": ["password=RTICFAKEtag6"],
    }
    row = {
        **base,
        "info": info,
        "matcher-name": "password=RTICFAKEm7",
        "template-id": "x password=RTICFAKEid8",
        "fuzzing_parameter": "password=RTICFAKEfp9",
    }
    imp.import_file(c, eid, write(tmp_path, [row]), adapter="nuclei")
    dump = "\n".join(c.conn.iterdump())
    assert "RTICFAKE" not in dump


def test_a_very_large_result_stays_readable_and_restores(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    base = rows_of()[4]
    big = '"\\\n' * 3000  # characters that grow when written as JSON
    info = {
        **base["info"],
        **dict.fromkeys(("description", "remediation", "impact"), big),
        "reference": [f"https://docs.example.test/{i}/{'r' * 480}" for i in range(50)],
        "tags": [f"{i}{'t' * 490}" for i in range(50)],
    }
    imp.import_file(c, eid, write(tmp_path, [{**base, "info": info}]), adapter="nuclei")
    content = c.conn.execute(
        "SELECT content FROM evidence_artifact WHERE kind = 'scanner_result'"
    ).fetchone()[0]
    assert json.loads(content)["result"]["rule_id"] == base["template-id"]
    inventory.rebuild_search_index(c, eid)


def test_evidence_cut_at_the_size_limit_does_not_block_reindexing() -> None:
    """Any adapter can reach the limit; the stored text is then not valid JSON."""
    c, eid = engagement_with_work()
    c.conn.execute(
        "INSERT INTO evidence_artifact SELECT ?, engagement_id,"
        " import_batch_id, source_record_id, kind, media_type, original_sha256, original_size,"
        " derived_sha256, derived_size, retention_class, 0, 1, redaction_policy,"
        " substr(content, 1, 40), created_at FROM evidence_artifact LIMIT 1",
        (new_id("evd"),),
    )
    assert inventory.rebuild_search_index(c, eid)["evidence"] > 0
