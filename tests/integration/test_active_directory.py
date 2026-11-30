"""Active Directory objects (SharpHound JSON) and the active-directory control pack, end to end."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from test_imports import leak_scan

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scope as scope_svc
from rtic.application.context import ServiceContext

ROOT = Path(__file__).resolve().parents[2] / "fixtures"
BH = ROOT / "third-party" / "bloodhound-ce" / "v6"
SYNTH = ROOT / "synthetic" / "ad-corp.users.json"


def ad_engagement(
    includes: tuple[str, ...] = ("testlab.local", "*.testlab.local", "*.example.test"),
    excludes: tuple[str, ...] = (),
) -> tuple[ServiceContext, str]:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c, name="Directory review")
    helpers.approved_scope(c, eng, includes=includes, excludes=excludes)
    return c, eng.id


def entities(c: ServiceContext, eid: str) -> dict[str, Any]:
    return {
        r["name"]: dict(r)
        for r in c.conn.execute(
            "SELECT e.*, a.kind AS asset_kind, a.identity_key AS asset_key FROM entity e"
            " JOIN asset a ON a.id = e.asset_id WHERE e.engagement_id = ?",
            (eid,),
        )
    }


def test_genuine_sharphound_files_import_as_directory_objects() -> None:
    c, eid = ad_engagement()
    totals = {}
    for name in ("domains", "users", "computers", "groups"):
        s = imp.import_file(c, eid, BH / f"{name}.json", adapter="sharphound")
        totals[name] = (s["entries"], s["accepted"], s["rejected"], s["quarantined"])
        assert any("not compute attack paths" in w for w in s["warnings"])
    assert totals == {
        "domains": (1, 1, 0, 0),
        "users": (17, 17, 0, 0),
        "computers": (4, 4, 0, 0),
        "groups": (30, 30, 0, 0),
    }
    ents = entities(c, eid)
    assert len(ents) == 52
    dfm = ents["DFM@TESTLAB.LOCAL"]
    assert (dfm["kind"], dfm["object_type"], dfm["asset_kind"], dfm["asset_key"]) == (
        "directory_object",
        "user",
        "ad_domain",
        "testlab.local",
    )
    assert json.loads(dfm["attributes"])["constrained_delegation"] is True
    win10 = ents["WIN10.TESTLAB.LOCAL"]
    assert (win10["asset_kind"], win10["asset_key"]) == ("host", "win10.testlab.local")
    # the computer's host sits inside its domain in the relationship graph
    edge = c.conn.execute(
        "SELECT count(*) FROM relationship r JOIN asset p ON p.id = r.src_id"
        " JOIN asset h ON h.id = r.dst_id WHERE p.kind = 'ad_domain' AND h.identity_key = ?",
        ("win10.testlab.local",),
    ).fetchone()[0]
    assert edge == 1
    kinds = {r[0] for r in c.conn.execute("SELECT DISTINCT kind FROM evidence_artifact")}
    assert kinds == {"directory_object"}
    again = imp.import_file(c, eid, BH / "users.json", adapter="sharphound")
    assert again["duplicate_of"]


def test_sensitive_properties_never_reach_the_database() -> None:
    c, eid = ad_engagement()
    s = imp.import_file(c, eid, SYNTH, adapter="sharphound")
    assert (s["entries"], s["accepted"]) == (6, 6)  # the deleted object is skipped
    assert any("1 deleted object(s) not imported" in w for w in s["warnings"])
    assert leak_scan(c.conn) == []  # description, *password, e-mail, logon script
    text = "\n".join(r[0] for r in c.conn.execute("SELECT content FROM evidence_artifact"))
    assert "MSSQLSvc/sql01.corp.example.test:1433" in text  # SPNs are kept
    assert "Summer2026" not in text and "logon.bat" not in text
    partial = entities(c, eid)["PARTIAL@CORP.EXAMPLE.TEST"]
    flags = json.loads(partial["attributes"])
    # account flags it did not report are unknown, never assumed; the empty lists it did report
    # (delegation targets, SID history) are real answers
    assert {flags[f] for f in ("enabled", "hasspn", "dontreqpreauth", "admincount")} == {None}
    assert flags["constrained_delegation"] is False


def test_scope_quarantines_out_of_scope_domains_and_hosts() -> None:
    c, eid = ad_engagement(
        includes=("testlab.local", "*.testlab.local"), excludes=("primary.testlab.local",)
    )
    s = imp.import_file(c, eid, BH / "computers.json", adapter="sharphound")
    assert (s["accepted"], s["quarantined"]) == (3, 1)
    assert "PRIMARY.TESTLAB.LOCAL" not in entities(c, eid)
    other = imp.import_file(c, eid, SYNTH, adapter="sharphound")
    assert (other["accepted"], other["quarantined"]) == (0, 6)  # corp.example.test not in scope


def plan(c: ServiceContext, eid: str) -> dict[tuple[str, str], str]:
    obl.install_builtin(c, "active-directory")
    summary = obl.generate_plan(c, eid, "active-directory")
    assert summary["entities_considered"] > 0
    items: list[dict[str, Any]] = []
    cursor = None
    while True:
        page = obl.list_obligations(c, eid, limit=200, after=cursor)
        items += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert all(x["subject_type"] == "entity" and x["subject_label"] for x in items)
    return {
        (x["subject_label"].split(" ", 1)[1], x["control_id"]): x["applicability"] for x in items
    }


def test_active_directory_pack_applicability() -> None:
    c, eid = ad_engagement()
    for name in ("domains", "users", "computers", "groups"):
        imp.import_file(c, eid, BH / f"{name}.json", adapter="sharphound")
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    a = plan(c, eid)
    # synthetic accounts cover what the lab data lacks
    assert a[("SVC_SQL@CORP.EXAMPLE.TEST", "AD-KERBEROAST")] == "applicable"
    assert a[("OLD_SPN@CORP.EXAMPLE.TEST", "AD-KERBEROAST")] == "not_applicable"  # disabled
    assert a[("BOB@CORP.EXAMPLE.TEST", "AD-KERBEROAST")] == "not_applicable"
    assert a[("NOPREAUTH@CORP.EXAMPLE.TEST", "AD-ASREP-ROAST")] == "applicable"
    assert a[("PARTIAL@CORP.EXAMPLE.TEST", "AD-KERBEROAST")] == "unknown"
    assert a[("PARTIAL@CORP.EXAMPLE.TEST", "AD-ASREP-ROAST")] == "unknown"
    assert a[("ALICE_ADM@CORP.EXAMPLE.TEST", "AD-PRIVILEGED-ACCOUNTS")] == "applicable"
    assert a[("BOB@CORP.EXAMPLE.TEST", "AD-PRIVILEGED-ACCOUNTS")] == "unknown"  # never assumed
    # genuine lab objects
    assert a[("KRBTGT@TESTLAB.LOCAL", "AD-KERBEROAST")] == "not_applicable"  # disabled
    assert a[("UNCONDEL@TESTLAB.LOCAL", "AD-UNCONSTRAINED-DELEGATION")] == "applicable"
    assert a[("PRIMARY.TESTLAB.LOCAL", "AD-UNCONSTRAINED-DELEGATION")] == "applicable"
    assert a[("PRIMARY.TESTLAB.LOCAL", "AD-LOCAL-ADMIN-PASSWORDS")] == "not_applicable"  # DC
    assert a[("WIN10.TESTLAB.LOCAL", "AD-LOCAL-ADMIN-PASSWORDS")] == "applicable"
    assert a[("WIN10.TESTLAB.LOCAL", "AD-RBCD")] == "applicable"
    assert a[("DFM@TESTLAB.LOCAL", "AD-CONSTRAINED-DELEGATION")] == "applicable"
    assert a[("ESID@TESTLAB.LOCAL", "AD-SID-HISTORY")] == "applicable"
    assert a[("GUEST@TESTLAB.LOCAL", "AD-ACCOUNT-PASSWORD-FLAGS")] == "not_applicable"  # disabled
    assert a[("DOMAIN ADMINS@TESTLAB.LOCAL", "AD-PRIVILEGED-ACCOUNTS")] == "applicable"
    assert a[("DOMAIN USERS@TESTLAB.LOCAL", "AD-PRIVILEGED-ACCOUNTS")] == "not_applicable"
    assert a[("TESTLAB.LOCAL", "AD-DOMAIN-TRUSTS")] == "applicable"
    assert a[("TESTLAB.LOCAL", "AD-DOMAIN-BASELINE")] == "applicable"
    assert a[("WIN10.TESTLAB.LOCAL", "AD-KERBEROAST")] == "not_applicable"  # users only


def test_flag_change_makes_conclusions_stale() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, SYNTH, adapter="sharphound")
    obl.install_builtin(c, "active-directory")
    obl.generate_plan(c, eid, "active-directory")
    target = next(
        x
        for x in obl.list_obligations(c, eid, limit=200, control_id="AD-ASREP-ROAST")["items"]
        if x["subject_label"] == "user BOB@CORP.EXAMPLE.TEST"
    )
    assert target["applicability"] == "not_applicable"
    doc = json.loads(SYNTH.read_text())
    for obj in doc["data"]:
        if obj["Properties"]["name"].startswith("BOB@"):
            obj["Properties"]["dontreqpreauth"] = True
    path = c.paths.root / "users-later.json"
    path.write_text(json.dumps(doc))
    s = imp.import_file(c, eid, path, adapter="sharphound")
    assert s["history"]["material_changes"] == 1
    assert s["history"]["obligations_marked_stale"] >= 1
    after = obl.get_obligation(c, eid, target["id"])
    assert after["freshness"] == "stale"
    assert any(
        "flag dontreqpreauth changed: off -> on" in ch["reason"] for ch in after["change_records"]
    )


def test_narrowed_scope_marks_entity_conclusions_stale() -> None:
    c, eid = ad_engagement()
    imp.import_file(c, eid, BH / "computers.json", adapter="sharphound")
    obl.install_builtin(c, "active-directory")
    obl.generate_plan(c, eid, "active-directory")
    na = next(
        x
        for x in obl.list_obligations(c, eid, limit=200, control_id="AD-RBCD")["items"]
        if x["applicability"] == "not_applicable"
        and x["subject_label"] == "computer PRIMARY.TESTLAB.LOCAL"
    )
    scope_svc.create_draft(c, eid, scope_svc.DraftFields(source_ref="change-request-2"))
    scope_svc.add_rule(
        c,
        eid,
        scope_svc.AddRule.model_validate({"effect": "exclude", "value": "primary.testlab.local"}),
    )
    d = scope_svc.get_version(c, eid, "draft")
    scope_svc.approve(c, eid, d.id, d.row_version)
    assert obl.get_obligation(c, eid, na["id"])["freshness"] == "stale"
