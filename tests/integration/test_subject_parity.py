"""Services and entities get the same treatment as web operations: proposals, filters, import diffs
and CLI output."""

from __future__ import annotations

import json
from typing import Any

import pytest
from test_active_directory import BH, SYNTH, ad_engagement
from test_network import SCAN, loopback_engagement

import helpers
from rtic.application import history, inventory, proposals
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.errors import ValidationFailed


def propose(c: ServiceContext, eid: str, subject: str, control: str) -> dict[str, Any]:
    agent = helpers.ctx(c.paths, "agent:claude-code")
    return proposals.create_proposal(
        agent,
        eid,
        proposals.ProposalInput(
            kind="obligation",
            subject_id=subject,
            text="missing test",
            payload={"control_id": control},
        ),
    )


def test_obligation_proposal_for_a_directory_object() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    obl.install_builtin(c, "active-directory")
    ent = inventory.list_entities(c, eid)["items"][0]["id"]
    p = propose(c, eid, ent, "AD-PRIVILEGED-ACCOUNTS")
    done = proposals.decide_proposal(c, eid, p["id"], True)
    o = obl.get_obligation(c, eid, done["result_id"])
    assert (o["subject_type"], o["subject_id"], o["applicability"]) == ("entity", ent, "unknown")


def test_obligation_proposal_for_a_network_service() -> None:
    c, eid = loopback_engagement()
    imp.import_file(c, eid, SCAN, adapter="nmap")
    obl.install_builtin(c, "network")
    ifc = c.conn.execute("SELECT id FROM interface WHERE port = 18443").fetchone()[0]
    p = propose(c, eid, ifc, "NET-TLS-CONFIG")
    done = proposals.decide_proposal(c, eid, p["id"], True)
    assert obl.get_obligation(c, eid, done["result_id"])["subject_type"] == "interface"


def test_obligation_proposal_must_match_the_controls_subject_type() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    obl.install_builtin(c, "network")
    ent = inventory.list_entities(c, eid)["items"][0]["id"]
    with pytest.raises(ValidationFailed, match="interface"):
        propose(c, eid, ent, "NET-TLS-CONFIG")


def test_evidence_filter_accepts_every_stored_kind() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, BH / "users.json", adapter="sharphound")
    page = inventory.list_evidence(c, eid, kind="directory_object", limit=200)
    assert len(page["items"]) == 17
    assert inventory.list_evidence(c, eid, kind="service_scan")["items"] == []
    with pytest.raises(ValidationFailed):
        inventory.list_evidence(c, eid, kind="nonsense")


def test_import_diff_reports_new_changed_and_missing_entities() -> None:
    c, eid = ad_engagement()
    first = imp.import_file(c, eid, SYNTH, adapter="sharphound")
    d = history.import_diff(c, eid, first["batch_id"])
    assert d["entities"]["new"]["total"] == 6
    assert "name" in d["entities"]["new"]["items"][0]
    later = c.paths.root / "users-later.json"
    doc = json.loads(SYNTH.read_text())
    doc["data"] = [o for o in doc["data"] if not o["Properties"]["name"].startswith("ALICE")]
    for o in doc["data"]:
        if o["Properties"]["name"].startswith("BOB@"):
            o["Properties"]["dontreqpreauth"] = True
    later.write_text(json.dumps(doc))
    second = imp.import_file(c, eid, later, adapter="sharphound")
    d = history.import_diff(c, eid, second["batch_id"])["entities"]
    assert d["new"]["total"] == 0
    assert [x["name"] for x in d["changed"]["items"]] == ["BOB@CORP.EXAMPLE.TEST"]
    assert d["changed"]["items"][0]["material"] is True
    assert [x["name"] for x in d["not_reobserved"]["items"]] == ["ALICE_ADM@CORP.EXAMPLE.TEST"]


def test_import_diff_does_not_report_types_the_file_cannot_contain() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, BH / "groups.json", adapter="sharphound")
    imp.import_file(c, eid, BH / "computers.json", adapter="sharphound")
    fewer = json.loads((BH / "computers.json").read_text())
    gone = fewer["data"].pop()["Properties"]["name"]
    path = c.paths.root / "fewer.json"
    path.write_text(json.dumps(fewer))
    s = imp.import_file(c, eid, path, adapter="sharphound")
    d = history.import_diff(c, eid, s["batch_id"])["entities"]
    assert [x["name"] for x in d["not_reobserved"]["items"]] == [gone]  # and no groups
