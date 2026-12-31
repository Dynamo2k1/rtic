"""Coverage map and burn-up: every obligation is in exactly one state, every number opens its
records, and the trend replayed from history ends at today's numbers."""

from __future__ import annotations

from typing import Any

import pytest
from test_active_directory import SYNTH, ad_engagement
from test_reports import engagement_with_work

import helpers
from rtic.application import coverage_map as cm
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.errors import NotFound, ValidationFailed


def size(c: ServiceContext, eid: str, **filters: Any) -> int:
    total, after = 0, None
    while True:
        page = obl.list_obligations(c, eid, after=after, limit=200, **filters)
        total += len(page["items"])
        after = page["next_cursor"]
        if after is None:
            return total


def test_every_obligation_is_in_exactly_one_state() -> None:
    c, eid = engagement_with_work()
    m = cm.coverage_map(c, eid)
    cov = obl.coverage(c, eid)
    assert list(m["totals"]) == list(cm.STATES)
    assert sum(m["totals"].values()) == cov["identified_obligations"]
    assert m["totals"]["reviewed"] == cov["evidence_reviewed_coverage"]["numerator"] == 2
    assert m["totals"]["concluded"] == 1  # accepted but inconclusive: not counted as reviewed
    assert m["totals"]["blocked"] == 1
    assert m["totals"]["unknown"] == cov["counts"]["unknown_applicability"]
    assert m["totals"]["not_applicable"] == cov["counts"]["not_applicable"]


def test_every_number_opens_exactly_its_records() -> None:
    c, eid = engagement_with_work()
    m = cm.coverage_map(c, eid)
    for state, n in m["totals"].items():
        assert size(c, eid, state=state) == n, state
    seen = 0
    for row in m["controls"]:
        assert sum(row["counts"].values()) == size(c, eid, control_id=row["control_id"])
        for asset, cell in row["cells"].items():
            for state, n in cell["counts"].items():
                assert size(c, eid, control_id=row["control_id"], asset_id=asset, state=state) == n
                seen += n
    assert seen == sum(m["totals"].values())
    assert sum(r["issues"] for r in m["controls"]) == 1


def test_map_covers_directory_objects_and_filters_by_pack() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    obl.install_builtin(c, "active-directory")
    obl.generate_plan(c, eid, "active-directory")
    m = cm.coverage_map(c, eid)
    assert [a["label"] for a in m["assets"]] == ["corp.example.test"]
    assert {r["pack_id"] for r in m["controls"]} == {"active-directory"}
    assert cm.coverage_map(c, eid, pack="active-directory")["totals"] == m["totals"]
    with pytest.raises((NotFound, ValidationFailed)):
        cm.coverage_map(c, eid, pack="nope")


def test_assets_are_capped_and_the_rest_is_stated(monkeypatch: pytest.MonkeyPatch) -> None:
    c, eid = engagement_with_work()
    full = cm.coverage_map(c, eid)
    assert len(full["assets"]) > 1 and full["assets_omitted"] == 0
    monkeypatch.setattr(cm, "MAX_ASSETS", 1)
    m = cm.coverage_map(c, eid)
    assert len(m["assets"]) == 1 and m["assets_omitted"] == len(full["assets"]) - 1
    assert m["totals"] == full["totals"]  # totals never depend on what is displayed


def test_trend_ends_at_the_current_numbers_and_starts_with_the_plan() -> None:
    c, eid = engagement_with_work()
    trend = cm.coverage_trend(c, eid)
    pts = trend["points"]
    now = cm.coverage_map(c, eid)["totals"]
    applicable = sum(n for s, n in now.items() if s not in ("unknown", "not_applicable"))
    assert pts[0]["completed"] == pts[0]["reviewed"] == 0 and pts[0]["applicable"] == applicable
    assert pts[-1]["applicable"] == applicable
    assert (pts[-1]["completed"], pts[-1]["reviewed"], pts[-1]["stale"]) == (3, 2, 0)
    assert [p["at"] for p in pts] == sorted({p["at"] for p in pts})
    assert {m["kind"] for m in trend["marks"]} == {"scope", "import"}


def test_trend_drops_reviewed_work_that_lost_its_evidence_backing() -> None:
    """A repeat attempt with the same outcome but no evidence no longer counts as reviewed."""
    c, eid = engagement_with_work()
    o = obl.list_obligations(c, eid, state="reviewed")["items"][0]
    again = obl.record_attempt(
        c,
        eid,
        o["id"],
        obl.AttemptInput.model_validate({"outcome": o["outcome"], "summary": "again"}),
        o["row_version"],
    )
    obl.review_obligation(c, eid, o["id"], "accepted", "ok", again["row_version"])
    assert cm.coverage_map(c, eid)["totals"]["reviewed"] == 1
    assert cm.coverage_trend(c, eid)["points"][-1]["reviewed"] == 1


def test_trend_is_downsampled_without_losing_the_last_point(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c, eid = engagement_with_work()
    last = cm.coverage_trend(c, eid)["points"][-1]
    monkeypatch.setattr(cm, "MAX_POINTS", 3)
    pts = cm.coverage_trend(c, eid)["points"]
    assert len(pts) <= 3 and pts[-1] == last


def test_empty_engagement_has_an_empty_map() -> None:
    c = helpers.ctx(helpers.workspace("empty-map"))
    eng = helpers.engagement(c)
    m = cm.coverage_map(c, eng.id)
    assert m["controls"] == [] and sum(m["totals"].values()) == 0
    assert cm.coverage_trend(c, eng.id)["points"] == []


def test_unknown_state_and_foreign_engagement_are_refused() -> None:
    c, eid = engagement_with_work()
    with pytest.raises(ValidationFailed):
        obl.list_obligations(c, eid, state="great")
    with pytest.raises(NotFound):
        cm.coverage_map(c, "eng_00000000000000000000000000")
