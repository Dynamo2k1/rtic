"""A newer pack version must not duplicate assessed work or hide it from coverage (ADR-0015)."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from test_reports import engagement_with_work

from rtic.application import coverage_map as cm
from rtic.application import obligations as obl
from rtic.application import proposals
from rtic.application.context import ServiceContext
from rtic.methodology.packs import builtin_packs


def next_version(c: ServiceContext, extra: bool = False) -> str:
    row = c.conn.execute("SELECT content FROM control_pack WHERE pack_id = 'web-api'").fetchone()
    pack: dict[str, Any] = json.loads(row[0])
    pack["version"] = "9.0.0"
    if extra:
        new = json.loads(json.dumps(pack["controls"][0]))
        new["control_id"] = "WEBAPI-NEW-CONTROL"
        pack["controls"].append(new)
    obl.install_pack(c, json.dumps(pack).encode())
    return "web-api@9.0.0"


def test_upgrade_keeps_existing_obligations_and_adds_only_new_controls() -> None:
    c, eid = engagement_with_work()
    before = obl.coverage(c, eid)
    ref = next_version(c, extra=True)
    plan = obl.generate_plan(c, eid, "web-api")
    assert plan["pack"] == ref
    assert plan["kept_from_other_versions"] == before["identified_obligations"]
    added = obl.list_obligations(c, eid, control_id="WEBAPI-NEW-CONTROL", limit=200)["items"]
    assert plan["created"] == len(added) > 0
    assert obl.generate_plan(c, eid, "web-api")["created"] == 0


def test_upgrade_names_controls_whose_meaning_changed() -> None:
    c, eid = engagement_with_work()
    row = c.conn.execute("SELECT content FROM control_pack WHERE pack_id = 'web-api'").fetchone()
    pack = json.loads(row[0])
    pack["version"] = "9.0.0"
    pack["controls"][0]["objective"] = "Something stricter."
    pack["controls"][1]["references"] = []  # new references alone do not change the work
    obl.install_pack(c, json.dumps(pack).encode())
    plan = obl.generate_plan(c, eid, "web-api")
    assert plan["kept_with_changed_objective"] == [pack["controls"][0]["control_id"]]


def test_a_pack_name_covers_every_installed_version() -> None:
    c, eid = engagement_with_work()
    before = obl.coverage(c, eid, pack="web-api")
    assert before["evidence_reviewed_coverage"]["numerator"] == 2
    ref = next_version(c)
    assert obl.coverage(c, eid, pack="web-api")["applicable"] == before["applicable"]
    assert cm.coverage_map(c, eid, pack="web-api")["totals"]["reviewed"] == 2
    assert obl.coverage(c, eid, pack=ref)["applicable"] == 0  # an exact version stays exact


def test_a_proposal_cannot_duplicate_work_from_an_older_pack_version() -> None:
    c, eid = engagement_with_work()
    o = obl.list_obligations(c, eid)["items"][0]
    next_version(c)
    p = proposals.create_proposal(
        c,
        eid,
        proposals.ProposalInput(
            kind="obligation",
            subject_id=o["subject_id"],
            text="again",
            payload={"control_id": o["control_id"]},
        ),
    )
    assert proposals.decide_proposal(c, eid, p["id"], True)["result_id"] == o["id"]


ID_FORMATS = {
    ("MITRE ATT&CK", "20.2"): r"T\d{4}(\.\d{3})?",
    ("CWE", "5.1"): r"CWE-\d+",
    ("OWASP WSTG", "4.2"): r"WSTG-[A-Z]{4}-\d{2}",
    ("OWASP API Security Top 10", "2023"): r"API\d+:2023",
    ("OWASP ASVS", "5.0.0"): r"\d+\.\d+",
    ("FINOS CCC Core", "v2025.10"): r"CCC\.Core\.CN\d{2}",
}
# CWE marks these "Discouraged" for mapping: too general to say what is wrong.
DISCOURAGED = {"CWE-269", "CWE-284", "CWE-285", "CWE-287"}


@pytest.mark.parametrize("name", sorted(builtin_packs()))
def test_builtin_references_name_their_edition(name: str) -> None:
    pack = json.loads(builtin_packs()[name])
    for control in pack["controls"]:
        assert control["references"], control["control_id"]
        for ref in control["references"]:
            pattern = ID_FORMATS.get((ref["framework"], ref["version"]))
            assert pattern, (control["control_id"], ref)
            assert re.fullmatch(pattern, ref["id"]), (control["control_id"], ref)
            assert ref["id"] not in DISCOURAGED, control["control_id"]


def test_builtin_names_are_unique() -> None:
    names = [json.loads(x)["pack_id"] for x in builtin_packs().values()]
    assert len(names) == len(set(names))
