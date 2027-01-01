"""The surface map: a tree from the engagement down to findings and evidence. Groups keep it small,
and a group never hides a finding or a number."""

from __future__ import annotations

from typing import Any

import pytest
from test_active_directory import SYNTH, ad_engagement
from test_reports import engagement_with_work

import helpers
from rtic.application import coverage_map as cm
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scanner_results as sr
from rtic.application import surface_map as sm
from rtic.application.context import ServiceContext
from rtic.errors import NotFound


def by_label(m: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {n["label"]: n for n in m["nodes"]}


def finding(c: ServiceContext, eid: str, title: str = "Synthetic problem", **kw: Any) -> str:
    issue = obl.list_obligations(c, eid, filters={"outcome": "issue_observed"})["items"][0]
    f = obl.FindingInput(
        title=title, severity="high", attempt_ids=[issue["deciding_attempt_id"]], **kw
    )
    return str(obl.create_finding(c, eid, f)["id"])


def test_the_tree_starts_at_the_engagement_and_adds_up() -> None:
    c, eid = engagement_with_work()
    m = sm.surface_map(c, eid)
    root = m["nodes"][0]
    assert (root["id"], root["type"], root["parent"], m["trail"]) == (eid, "engagement", None, [])
    totals = {k: v for k, v in cm.coverage_map(c, eid)["totals"].items() if v}
    assert root["counts"] == totals
    ids = {n["id"] for n in m["nodes"]}
    assert len(ids) == len(m["nodes"])
    for n in m["nodes"][1:]:
        assert n["parent"] in ids
    # Below an open node the parts add up to the whole: nothing is dropped without a word.
    for parent in [n for n in m["nodes"] if n["open"] and n["type"] in ("engagement", "asset")]:
        kids = [n for n in m["nodes"] if n["parent"] == parent["id"]]
        for state, total in parent["counts"].items():
            assert sum(k["counts"].get(state, 0) for k in kids) == total, (parent["label"], state)


def test_look_alike_siblings_become_one_group_that_opens() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    asset = c.conn.execute("SELECT id FROM asset").fetchone()[0]
    m = sm.surface_map(c, eid, root=asset)
    group = next(n for n in m["nodes"] if n["type"] == "group")
    assert group["of"] == "entity" and group["members"] >= sm.GROUP_MIN and not group["open"]
    assert group["children"] == group["members"]
    opened = sm.surface_map(c, eid, root=asset, opened=[group["id"]])
    inside = [n for n in opened["nodes"] if n["parent"] == group["id"]]
    assert len(inside) == group["members"] and {n["type"] for n in inside} == {"entity"}
    assert [n["label"] for n in inside] == sorted(n["label"] for n in inside)


def test_a_long_group_opens_in_parts_and_says_how_many_are_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    asset = c.conn.execute("SELECT id FROM asset").fetchone()[0]
    monkeypatch.setattr(sm, "PART", 2)
    group = next(n for n in sm.surface_map(c, eid, root=asset)["nodes"] if n["type"] == "group")
    m = sm.surface_map(c, eid, root=asset, opened=[group["id"]])
    inside = [n for n in m["nodes"] if n["parent"] == group["id"]]
    assert [n["type"] for n in inside] == ["entity", "entity", "group"]
    assert inside[-1]["members"] == group["members"] - 2 and inside[-1]["rest"] is True
    more = sm.surface_map(c, eid, root=asset, opened=[group["id"], inside[-1]["id"]])
    assert len([n for n in more["nodes"] if n["type"] == "entity"]) == 4


def test_a_finding_is_a_node_and_its_place_is_never_grouped() -> None:
    c, eid = engagement_with_work()
    fid = finding(c, eid)
    m = sm.surface_map(c, eid)
    f = next(n for n in m["nodes"] if n["id"] == fid)
    assert (f["type"], f["severity"], f["status"]) == ("finding", "high", "draft")
    # Every node on the way up shows it.
    nodes = {n["id"]: n for n in m["nodes"]}
    up = f["parent"]
    seen = []
    while up:
        # The shared workspace already has one medium finding here and one without a place.
        count = 3 if nodes[up]["type"] == "engagement" else 2
        assert nodes[up]["findings"] == {"count": count, "worst": "high"}
        seen.append(nodes[up]["type"])
        up = nodes[up]["parent"]
    assert seen == ["operation", "interface", "asset", "engagement"]


def test_a_finding_as_root_shows_its_trail_and_evidence() -> None:
    c, eid = engagement_with_work()
    evd = c.conn.execute("SELECT id FROM evidence_artifact ORDER BY id LIMIT 1").fetchone()[0]
    fid = finding(c, eid, evidence_ids=[evd])
    m = sm.surface_map(c, eid, root=fid)
    assert [t["type"] for t in m["trail"]] == ["engagement", "asset", "interface", "operation"]
    assert [n["id"] for n in m["nodes"]] == [fid, evd]
    assert m["nodes"][1]["relation"] == "supporting evidence"


def test_rejected_findings_are_left_out_and_unplaced_ones_hang_on_the_engagement() -> None:
    c, eid = engagement_with_work()
    loose = obl.create_finding(c, eid, obl.FindingInput(title="No place yet"))
    f = by_label(sm.surface_map(c, eid))["No place yet"]
    assert f["parent"] == eid
    obl.review_finding(c, eid, loose["id"], "rejected", "synthetic", loose["row_version"])
    assert "No place yet" not in by_label(sm.surface_map(c, eid))


def test_a_searched_record_is_pulled_out_of_its_group() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    hits = sm.find(c, eid, "svc_sql")["items"]
    assert hits and hits[0]["type"] == "entity" and "SVC_SQL" in hits[0]["label"].upper()
    m = sm.surface_map(c, eid, show=[hits[0]["id"]])
    node = next(n for n in m["nodes"] if n["id"] == hits[0]["id"])
    assert node["parent"] in {n["id"] for n in m["nodes"] if n["open"]}
    # Wildcards of the database have no meaning here.
    assert sm.find(c, eid, "%%")["items"] == [] and sm.find(c, eid, "_____")["items"] == []


def test_closing_and_parameters_on_demand() -> None:
    c, eid = engagement_with_work()
    m = sm.surface_map(c, eid)
    assert not [n for n in m["nodes"] if n["type"] == "parameter"]
    op = next(n for n in m["nodes"] if n["type"] == "operation" and n["children"])
    n_params = c.conn.execute(
        "SELECT count(*) FROM parameter WHERE operation_id = ?", (op["id"],)
    ).fetchone()[0]
    m2 = sm.surface_map(c, eid, opened=[op["id"]])
    below = [n for n in m2["nodes"] if n["parent"] == op["id"]]
    assert sum(n.get("members", 1) for n in below) == n_params
    closed = sm.surface_map(c, eid, closed=[eid])
    assert [n["id"] for n in closed["nodes"]] == [eid] and closed["nodes"][0]["children"] > 0


def test_the_map_opens_only_as_much_as_a_person_can_read(monkeypatch: pytest.MonkeyPatch) -> None:
    c, eid = engagement_with_work()
    monkeypatch.setattr(sm, "AUTO_NODES", 4)
    monkeypatch.setattr(sm, "AUTO_WITH_FINDINGS", 4)
    m = sm.surface_map(c, eid)
    assert len(m["nodes"]) <= 4 + 1
    shut = [n for n in m["nodes"] if n["children"] and not n["open"]]
    assert shut  # what is not drawn is visible as a number on its parent


def test_new_scanner_results_are_counted_where_they_belong() -> None:
    c, eid = engagement_with_work()
    from test_scanner_results import FIX  # the synthetic Nuclei file

    imp.import_file(c, eid, FIX, adapter="nuclei")
    new = sr.list_results(c, eid, status="new")["items"]
    assert sm.surface_map(c, eid)["nodes"][0]["results"] == len(new) > 0


def test_other_engagements_stay_out() -> None:
    c, eid = engagement_with_work()
    other = helpers.engagement(c, "Second")
    asset = c.conn.execute("SELECT id FROM asset WHERE engagement_id = ?", (eid,)).fetchone()[0]
    with pytest.raises(NotFound):
        sm.surface_map(c, other.id, root=asset)
    m = sm.surface_map(c, other.id, show=[asset], opened=[asset])
    assert [n["id"] for n in m["nodes"]] == [other.id]
    assert sm.find(c, other.id, "example")["items"] == []
