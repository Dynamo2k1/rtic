"""Lists that carry the daily work: sorting, built-in and saved views, and review in batches."""

from __future__ import annotations

from typing import Any

import pytest
from test_reports import engagement_with_work
from test_scanner_results import scanned

import helpers
from rtic.application import obligations as obl
from rtic.application import scanner_results as sr
from rtic.application import views
from rtic.application.context import ServiceContext
from rtic.errors import Conflict, NotFound, PermissionDenied, ValidationFailed


def every(fn: Any, c: ServiceContext, eid: str, limit: int = 3, **kw: Any) -> list[dict[str, Any]]:
    """All rows of a list, read page by page."""
    out: list[dict[str, Any]] = []
    after = None
    while True:
        page = fn(c, eid, after=after, limit=limit, **kw)
        out += page["items"]
        after = page["next_cursor"]
        if after is None:
            return out


# ------------------------------------------------------------------ sorting


@pytest.mark.parametrize("key", ["control", "subject", "priority", "updated"])
def test_checks_sort_both_ways_across_pages(key: str) -> None:
    c, eid = engagement_with_work()
    plain = every(obl.list_obligations, c, eid)
    column = {"control": "control_id", "subject": "subject_label", "updated": "updated_at"}.get(
        key, key
    )
    for sort, reverse in ((key, False), (f"-{key}", True)):
        rows = every(obl.list_obligations, c, eid, sort=sort)
        assert len({r["id"] for r in rows}) == len(rows) == len(plain)  # none twice, none lost
        values = [r[column] for r in rows]
        assert values == sorted(values, reverse=reverse)


@pytest.mark.parametrize("key", ["title", "target", "tool", "seen", "last_seen"])
def test_scanner_results_sort_both_ways_across_pages(key: str) -> None:
    c, eid, _ = scanned()
    plain = every(sr.list_results, c, eid)
    column = {"seen": "sightings", "last_seen": "last_seen_at"}.get(key, key)
    for sort, reverse in ((key, False), (f"-{key}", True)):
        rows = every(sr.list_results, c, eid, limit=2, sort=sort)
        assert len({r["id"] for r in rows}) == len(rows) == len(plain)
        values = [r[column].lower() if isinstance(r[column], str) else r[column] for r in rows]
        assert values == sorted(values, reverse=reverse)


def test_unknown_sort_is_refused() -> None:
    c, eid = engagement_with_work()
    for fn in (obl.list_obligations, sr.list_results):
        with pytest.raises(ValidationFailed, match="sort"):
            fn(c, eid, sort="id; DROP TABLE finding")


def test_scanner_results_take_several_severities() -> None:
    c, eid, _ = scanned()
    rows = every(sr.list_results, c, eid)
    want = {r["id"] for r in rows if r["severity"] in ("critical", "high")}
    got = every(sr.list_results, c, eid, severity="critical,high")
    assert want and {r["id"] for r in got} == want
    with pytest.raises(ValidationFailed):
        sr.list_results(c, eid, severity="critical,loud")


# ------------------------------------------------------------------ views


def test_built_in_views_count_exactly_what_they_open() -> None:
    c, eid, _ = scanned()
    for page, fn in (("matrix", obl.list_obligations), ("results", sr.list_results)):
        got = views.list_views(c, eid, page)
        assert len(got) >= 4 and all(v["built_in"] for v in got)
        for v in got:
            rows = every(fn, c, eid, limit=100, **views.arguments(page, v["query"]))
            assert v["count"] == len(rows), v["name"]
        assert any(v["count"] for v in got)


def test_a_saved_view_works_in_every_engagement() -> None:
    c, eid = engagement_with_work()
    other = helpers.engagement(c, "Second", "Second program").id
    v = views.save_view(
        c, "matrix", "Issues, by control", {"set": "issue_observed", "sort": "control"}
    )
    mine = [x for x in views.list_views(c, eid, "matrix") if not x["built_in"]]
    assert [(x["id"], x["name"], x["query"]) for x in mine] == [
        (v["id"], "Issues, by control", {"set": "issue_observed", "sort": "control"})
    ]
    assert mine[0]["count"] == len(
        every(obl.list_obligations, c, eid, coverage_set="issue_observed")
    )
    assert [x["count"] for x in views.list_views(c, other, "matrix") if not x["built_in"]] == [0]
    assert not [x for x in views.list_views(c, eid, "results") if not x["built_in"]]
    views.delete_view(c, v["id"])
    assert all(x["built_in"] for x in views.list_views(c, eid, "matrix"))
    with pytest.raises(NotFound):
        views.delete_view(c, v["id"])
    log = [r[0] for r in c.conn.execute("SELECT action FROM audit_event ORDER BY seq DESC LIMIT 2")]
    assert log == ["saved_view.delete", "saved_view.save"]


@pytest.mark.parametrize(
    "query",
    [
        {},  # shows everything: nothing to save
        {"set": "nonsense"},
        {"sort": "nonsense"},
        {"limit": "5"},
        {"asset": "ast_00000000000000000000000000"},  # only means something in one engagement
        {"outcome": "x' OR 1=1 --"},
    ],
)
def test_a_view_that_could_not_be_opened_is_refused(query: dict[str, str]) -> None:
    c, _ = engagement_with_work()
    with pytest.raises(ValidationFailed):
        views.save_view(c, "matrix", "Broken", query)
    assert c.conn.execute("SELECT count(*) FROM saved_view").fetchone()[0] == 0


def test_view_names_are_unique_short_and_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    c, eid = engagement_with_work()
    views.save_view(c, "matrix", "  Blocked by  us ", {"state": "blocked"})
    for name in ("Blocked by us", "blocked BY us", "Blocked"):  # the last is a built-in one
        with pytest.raises(Conflict):
            views.save_view(c, "matrix", name, {"state": "stale"})
    views.save_view(c, "results", "Blocked by us", {"status": "new"})  # another list
    for bad in ("", "  ", "x" * 61):
        with pytest.raises(ValidationFailed):
            views.save_view(c, "matrix", bad, {"state": "stale"})
    secret = "password=Sup3rS3cretValue"
    assert "Sup3r" not in views.save_view(c, "matrix", secret, {"state": "stale"})["name"]
    monkeypatch.setattr(views, "MAX_VIEWS", 2)
    with pytest.raises(ValidationFailed, match="2"):
        views.save_view(c, "matrix", "One more", {"state": "open"})
    with pytest.raises(ValidationFailed):
        views.list_views(c, eid, "nonsense")


def test_agents_do_not_change_the_lists_of_people() -> None:
    c, _ = engagement_with_work()
    v = views.save_view(c, "matrix", "Mine", {"state": "blocked"})
    agent = helpers.ctx(c.paths, "agent:bot")
    with pytest.raises(PermissionDenied):
        views.save_view(agent, "matrix", "Theirs", {"state": "blocked"})
    with pytest.raises(PermissionDenied):
        views.delete_view(agent, v["id"])


# ------------------------------------------------------------------ review in batches


def test_batch_review_says_first_what_would_be_accepted() -> None:
    c, eid = engagement_with_work()
    evidence = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    todo = obl.list_obligations(c, eid, state="open", limit=2)["items"]
    for item, ids in zip(todo, ([evidence], []), strict=True):
        attempt = obl.AttemptInput(
            outcome="no_issue_observed",
            summary="Nothing seen",
            conditions="as a normal user",
            not_tried="other roles",
            evidence_ids=ids,
        )
        obl.record_attempt(c, eid, item["id"], attempt, item["row_version"])
    rows = every(obl.list_obligations, c, eid)
    got = obl.review_preview(c, eid, [r["id"] for r in rows])
    assert [g["id"] for g in got] == [r["id"] for r in rows]
    by_id = {r["id"]: r for r in rows}
    for g in got:
        r = by_id[g["id"]]
        assert (g["outcome"], g["review"], g["row_version"]) == (
            r["outcome"],
            r["review"],
            r["row_version"],
        )
        if r["execution"] != "completed" and r["applicability"] != "not_applicable":
            assert g["state"] == "refused" and g["reasons"]
        elif r["review"] == "accepted":
            assert g["state"] == "refused"
        else:
            assert g["state"] in ("ready", "look")
            assert (g["state"] == "look") == bool(g["reasons"])
        if g["state"] == "ready" and r["applicability"] != "not_applicable":
            assert r["evidence_count"] > 0 and r["outcome"] != "inconclusive"
    assert [next(g["state"] for g in got if g["id"] == t["id"]) for t in todo] == ["ready", "look"]


def test_batch_review_preview_is_bounded_and_keeps_to_its_engagement() -> None:
    c, eid = engagement_with_work()
    other = helpers.engagement(c, "Second", "Second program").id
    oid = every(obl.list_obligations, c, eid)[0]["id"]
    with pytest.raises(NotFound):
        obl.review_preview(c, other, [oid])
    for bad in ([], ["x"] * 0, [f"obl_{i}" for i in range(101)]):
        with pytest.raises(ValidationFailed):
            obl.review_preview(c, eid, bad)
