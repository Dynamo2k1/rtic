"""The HTML report: one safe file for a client, honest about what was not tested."""

from __future__ import annotations

import base64
import hashlib
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from test_reports import EVIL_TITLE, FIXTURES, engagement_with_work

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import reports
from rtic.application.context import ServiceContext

VOID = {"meta", "br", "hr", "img", "link", "input"}


class Page(HTMLParser):
    """Collects tags and text, and fails on tags that do not nest."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.stack: list[str] = []
        self.words: list[str] = []
        self.ids: list[str] = []
        self.feed(text)
        self.close()
        assert self.stack == []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        self.ids += [v for k, v in attrs if k == "id" and v]
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))

    def handle_endtag(self, tag: str) -> None:
        assert self.stack.pop() == tag

    def handle_data(self, data: str) -> None:
        if not self.stack or self.stack[-1] != "style":
            self.words.append(data)

    @property
    def text(self) -> str:
        return " ".join(" ".join(self.words).split())


def render(c: ServiceContext, eid: str) -> tuple[str, Page]:
    text = reports.render_report(reports.report_data(c, eid), "html")
    return text, Page(text)


def test_one_file_without_scripts_or_outside_requests() -> None:
    c, eid = engagement_with_work()
    text, page = render(c, eid)
    assert text.startswith("<!DOCTYPE html>\n<html lang=")
    names = {t for t, _ in page.tags}
    assert not names & {"script", "img", "link", "iframe", "object", "form", "base"}
    for tag, attrs in page.tags:
        assert not any(k.startswith("on") or k in ("style", "src", "srcset") for k in attrs), tag
        assert (attrs.get("href") or "#").startswith("#")
    assert len(page.ids) == len(set(page.ids))
    targets = {a["href"][1:] for _, a in page.tags if a.get("href")}  # type: ignore[index]
    assert targets <= set(page.ids)
    css = re.search(r"<style>(.*?)</style>", text, re.S)
    assert css and "@import" not in css[1] and "http" not in css[1]
    digest = base64.b64encode(hashlib.sha256(css[1].encode()).digest()).decode()
    policy = next(a["content"] for t, a in page.tags if t == "meta" and "http-equiv" in a)
    assert policy and "default-src 'none'" in policy and f"'sha256-{digest}'" in policy
    assert EVIL_TITLE in page.text and "<img src=x onerror=alert(1)>" in page.text


def test_states_results_and_what_was_not_tested() -> None:
    c, eid = engagement_with_work()
    imp.import_file(c, eid, FIXTURES / "nuclei-a.jsonl", adapter="nuclei")
    d = reports.report_data(c, eid)
    _, page = render(c, eid)
    for heading in (
        *("Summary", "Findings", "Coverage", "Not tested or not settled", "Retests"),
        *("Timeline", "Scope and authorization", "Evidence sources", "How to read this"),
    ):
        assert heading in page.text, heading
    totals = d["coverage_map"]["totals"]
    applicable = sum(totals[k] for k in ("reviewed", "concluded", "stale", "blocked", "open"))
    assert f"{totals['reviewed']} of {applicable}" in page.text
    assert "no test account" in page.text  # why something was blocked
    left = d["residual"]
    assert {k: v["total"] for k, v in left.items()} == {
        k: totals[k] for k in ("blocked", "open", "stale", "concluded", "unknown")
    }
    assert "5 scanner results" in page.text and "not findings" in page.text
    assert "Exposed Configuration File" not in page.text
    assert "does not mean the subject is secure" in page.text
    assert "RTICFAKE" not in page.text.upper()


def test_invisible_direction_and_control_characters_are_shown() -> None:
    c, eid = engagement_with_work()
    obl.create_finding(c, eid, obl.FindingInput(title="invoice\u202egpj.exe \x07 end"))
    text, page = render(c, eid)
    assert "\u202e" not in text and "\x07" not in text
    assert "invoice\\u202egpj.exe \\x07 end" in page.text


def test_retests_show_the_original_beside_the_new_result() -> None:
    c, eid = engagement_with_work()
    item = next(
        o
        for o in obl.list_obligations(c, eid, limit=100)["items"]
        if o["outcome"] == "issue_observed"
    )
    obl.record_attempt(
        c,
        eid,
        item["id"],
        obl.AttemptInput.model_validate(
            {"outcome": "no_issue_observed", "summary": "Fixed in build 2", "retest": True}
        ),
        item["row_version"],
    )
    [r] = reports.report_data(c, eid)["retests"]
    assert (r["before"]["outcome"], r["after"]["outcome"]) == (
        "issue_observed",
        "no_issue_observed",
    )
    _, page = render(c, eid)
    assert "Fixed in build 2" in page.text


def test_an_empty_engagement_makes_no_claims() -> None:
    c = helpers.ctx(helpers.workspace("html-empty"))
    eng = helpers.engagement(c)
    _, page = render(c, eng.id)
    assert "No approved scope" in page.text and "No plan yet" in page.text
    assert "0 of 0" not in page.text and "NaN" not in page.text


def test_written_as_a_private_audited_file(tmp_path: Path) -> None:
    c, eid = engagement_with_work()
    out = tmp_path / "r.html"
    reports.write_report(c, eid, out, "html")
    assert out.stat().st_mode & 0o777 == 0o600
    data, media, ext = reports.render_download(c, eid, "html")
    assert media.startswith("text/html") and ext == "html" and data.startswith(b"<!DOCTYPE")


# ------------------------------------------------------------------ before sending


def codes(c: ServiceContext, eid: str) -> dict[str, dict[str, object]]:
    return {x["code"]: x for x in reports.report_checks(c, eid)["items"]}


def test_checks_name_what_to_fix_and_what_stays_open() -> None:
    c, eid = engagement_with_work()
    imp.import_file(c, eid, FIXTURES / "nuclei-a.jsonl", adapter="nuclei")
    found = codes(c, eid)
    assert found["finding_incomplete"]["level"] == "fix"  # no impact and no remediation
    assert found["draft_findings"]["count"] == 1
    assert found["scanner_results_new"]["count"] == 5
    assert found["unknown_applicability"]["level"] == "open"
    assert "possible_secret" not in found and "scope_missing" not in found
    for item in found.values():
        assert item["message"] and len(item["ids"]) <= 20  # type: ignore[arg-type]


def test_checks_find_secrets_that_older_versions_stored() -> None:
    c, eid = engagement_with_work()
    f = obl.create_finding(c, eid, obl.FindingInput(title="Old text"))
    c.conn.execute(
        "UPDATE finding SET description = 'Authorization: Bearer RTICFAKEoldtoken' WHERE id = ?",
        (f["id"],),
    )
    hit = codes(c, eid)["possible_secret"]
    assert hit["level"] == "fix" and hit["ids"] == [f["id"]]


def test_an_issue_without_a_finding_is_named() -> None:
    c, eid = engagement_with_work()
    item = next(
        o
        for o in obl.list_obligations(c, eid, limit=100)["items"]
        if o["state"] == "open" and o["applicability"] == "applicable"
    )
    obl.record_attempt(
        c,
        eid,
        item["id"],
        obl.AttemptInput.model_validate({"outcome": "issue_observed", "summary": "s"}),
        item["row_version"],
    )
    assert codes(c, eid)["issue_without_finding"]["ids"] == [item["id"]]


def test_no_scope_is_the_first_thing_to_fix() -> None:
    c = helpers.ctx(helpers.workspace("html-noscope"))
    eng = helpers.engagement(c)
    result = reports.report_checks(c, eng.id)
    assert result["items"][0]["code"] == "scope_missing" and result["ready"] is False


@pytest.mark.parametrize("count", [1, 3])
def test_large_lists_are_capped_and_say_so(count: int, monkeypatch: pytest.MonkeyPatch) -> None:
    c, eid = engagement_with_work()
    monkeypatch.setattr(reports, "MAX_RESIDUAL", count)
    left = reports.report_data(c, eid)["residual"]["unknown"]
    assert len(left["items"]) == count and left["total"] > count
    _, page = render(c, eid)
    assert f"{left['total'] - count} more" in page.text
