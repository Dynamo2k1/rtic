"""The WSTG pack, and checklists of a framework: what is planned, settled, or not in the plan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_reports import engagement_with_work

import helpers
from rtic.application import checklists, coverage_map
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.errors import ValidationFailed
from rtic.methodology.packs import builtin_packs, parse_pack

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SCAN = FIXTURES / "genuine" / "nmap-7.98" / "scan-loopback-services.xml"
WSTG_SIZES = {
    "INFO": 10, "CONF": 11, "IDNT": 5, "ATHN": 10, "ATHZ": 4, "SESS": 9,
    "INPV": 19, "ERRH": 2, "CRYP": 4, "BUSL": 9, "CLNT": 13, "APIT": 1,
}  # fmt: skip


def wstg() -> dict[str, object]:
    name = next(n for n in builtin_packs() if n.startswith("wstg-"))
    return dict(json.loads(builtin_packs()[name]))


def test_the_pack_has_every_test_of_wstg_4_2_once() -> None:
    spec, _, _ = parse_pack(json.dumps(wstg()).encode())
    want = [f"WSTG-{c}-{n:02d}" for c, size in WSTG_SIZES.items() for n in range(1, size + 1)]
    assert [c.control_id for c in spec.controls] == want and len(want) == 97
    for c in spec.controls:
        refs = {(r.framework, r.version, r.id) for r in c.references}
        assert ("OWASP WSTG", "4.2", c.control_id) in refs
        assert c.subject == "interface" and c.expected_evidence
    texts = [c.objective for c in spec.controls]
    assert len(set(texts)) == 97 and len({c.title for c in spec.controls}) == 97


def test_wstg_is_planned_once_per_web_origin_and_not_for_network_services() -> None:
    c = helpers.ctx(helpers.workspace("wstg"))
    eng = helpers.engagement(c)
    eid = eng.id
    helpers.approved_scope(c, eng, includes=("*.example.test", "127.0.0.1"))
    imp.import_file(c, eid, FIXTURES / "synthetic" / "web-a.har")
    imp.import_file(c, eid, SCAN, adapter="nmap")
    obl.install_builtin(c, "wstg")
    origins, services = (
        c.conn.execute("SELECT count(*) FROM interface WHERE kind = ?", (k,)).fetchone()[0]
        for k in ("web_origin", "network_service")
    )
    assert origins and services
    plan = obl.generate_plan(c, eid, "wstg")
    excluded = sum(plan["operations_excluded"].values())
    assert plan["created"] == 97 * (origins - excluded) > 0
    # What needs a feature nobody has seen yet is undecided, never silently dropped.
    assert plan["by_applicability"]["unknown"] and plan["by_applicability"]["applicable"]
    kinds = c.conn.execute(
        "SELECT DISTINCT i.kind FROM assessment_obligation o"
        " JOIN interface i ON i.id = o.subject_id"
    ).fetchall()
    assert [k[0] for k in kinds] == ["web_origin"]


def test_a_checklist_names_what_the_plan_leaves_out() -> None:
    c, eid = engagement_with_work()  # planned with the web-api pack only
    got = checklists.checklist(c, eid, "wstg")
    items = {i["id"]: i for g in got["groups"] for i in g["items"]}
    assert len(items) == 97 == got["planned"] + got["not_planned"]
    idor = items["WSTG-ATHZ-04"]
    assert [x["control_id"] for x in idor["controls"]] == ["WEBAPI-AUTHZ-OBJECT"]
    rows = {r["control_id"]: r for r in coverage_map.coverage_map(c, eid)["controls"]}
    assert idor["counts"] == rows["WEBAPI-AUTHZ-OBJECT"]["counts"]
    assert items["WSTG-CRYP-02"]["controls"] == [] and items["WSTG-CRYP-02"]["counts"] is None
    assert got["not_planned"] == sum(1 for i in items.values() if i["counts"] is None) > 80

    obl.install_builtin(c, "wstg")
    obl.generate_plan(c, eid, "wstg")
    full = checklists.checklist(c, eid, "wstg")
    assert full["not_planned"] == 0
    both = next(i for g in full["groups"] for i in g["items"] if i["id"] == "WSTG-ATHZ-04")
    assert [x["control_id"] for x in both["controls"]] == ["WEBAPI-AUTHZ-OBJECT", "WSTG-ATHZ-04"]


@pytest.mark.parametrize(("name", "size"), [("api-top-10", 10), ("asvs", 80), ("wstg", 97)])
def test_every_checklist_works_without_a_plan_and_holds_every_reference(
    name: str, size: int
) -> None:
    c, eid = engagement_with_work()
    got = checklists.checklist(c, eid, name)
    ids = [i["id"] for g in got["groups"] for i in g["items"]]
    assert len(ids) == len(set(ids)) == size
    used = {
        r["id"]
        for data in builtin_packs().values()
        for control in json.loads(data)["controls"]
        for r in control["references"]
        if (r["framework"], r["version"]) == (got["framework"], got["version"])
    }
    assert used and used <= set(ids)
    assert "never means" in got["notice"]


def test_the_short_form_for_agents_names_gaps_and_every_missing_item() -> None:
    c, eid = engagement_with_work()
    full, short = checklists.checklist(c, eid, "wstg"), checklists.compact(c, eid, "wstg")
    missing = [i["id"] for g in full["groups"] for i in g["items"] if not i["controls"]]
    assert short["not_planned"] == missing
    assert [i["id"] for i in short["planned"]] == [
        i["id"] for g in full["groups"] for i in g["items"] if i["controls"]
    ]
    assert all(0 not in i["counts"].values() for i in short["planned"])
    assert len(json.dumps(short)) < 15_000


def test_builtin_packs_say_whether_they_are_installed() -> None:
    c, _ = engagement_with_work()
    before = {p["pack_id"]: p for p in obl.list_builtin(c)}
    assert set(before) == {json.loads(x)["pack_id"] for x in builtin_packs().values()}
    assert before["web-api"]["installed"] and not before["wstg"]["installed"]
    assert before["wstg"]["controls"] == 97
    obl.install_builtin(c, "wstg")
    assert {p["pack_id"]: p for p in obl.list_builtin(c)}["wstg"]["installed"]


def test_unknown_checklists_are_refused() -> None:
    c, eid = engagement_with_work()
    with pytest.raises(ValidationFailed):
        checklists.checklist(c, eid, "iso")
