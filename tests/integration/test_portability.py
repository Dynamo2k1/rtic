"""Export / restore / backup round trips (spec §13, §19): same IDs, links, counts and hashes."""

from __future__ import annotations

import json
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import inventory as inv
from rtic.application import obligations as obl
from rtic.application import portability as port
from rtic.application import proposals, retests, scanner_results, tasks
from rtic.application import scope as scope_svc
from rtic.application.context import ServiceContext
from rtic.domain.clock import utcnow
from rtic.errors import Conflict, PermissionDenied, ValidationFailed
from rtic.reporting import archive

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"


def rich_engagement() -> tuple[ServiceContext, str]:
    """An engagement touching every exported table, with scope history v1..v3."""
    c = helpers.ctx(helpers.workspace("src"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    scope_svc.create_draft(c, eng.id)
    scope_svc.add_rule(
        c,
        eng.id,
        scope_svc.AddRule.model_validate(
            {"effect": "include", "value": "192.0.2.0/24", "ports": "443"}
        ),
    )
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)  # v1 superseded, v2 approved
    scope_svc.create_draft(c, eng.id)  # v3 open draft
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    imp.import_file(c, eng.id, FIXTURES / "inventory.json", adapter="inventory-json")
    imp.import_file(c, eng.id, FIXTURES / "api-a.openapi.yaml", adapter="openapi")
    imp.import_file(c, eng.id, FIXTURES / "web-a.burp.xml", adapter="burp")
    imp.import_file(c, eng.id, FIXTURES / "ad-corp.users.json", adapter="sharphound")
    imp.import_file(c, eng.id, FIXTURES / "nuclei-a.jsonl", adapter="nuclei")
    reported = scanner_results.list_results(c, eng.id)["items"]
    scanner_results.dismiss(c, eng.id, [reported[1]["id"]], "synthetic reason")
    scanner_results.promote(c, eng.id, [reported[0]["id"]])
    obl.install_builtin(c, "web-api")
    obl.create_context(c, eng.id, obl.CreateContext(label="role:user"))
    obl.generate_plan(c, eng.id, "web-api")
    o = obl.list_obligations(
        c, eng.id, control_id="WEBAPI-AUTHZ-FUNCTION", filters={"applicability": "applicable"}
    )["items"][0]
    evd = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    o = obl.record_attempt(
        c,
        eng.id,
        o["id"],
        obl.AttemptInput.model_validate(
            {"outcome": "issue_observed", "summary": "s", "evidence_ids": [evd]}
        ),
        o["row_version"],
    )
    o = obl.review_obligation(c, eng.id, o["id"], "accepted", "ok", o["row_version"])
    att = obl.get_obligation(c, eng.id, o["id"])["deciding_attempt_id"]
    f = obl.create_finding(
        c, eng.id, obl.FindingInput(title="Synthetic issue", attempt_ids=[att], evidence_ids=[evd])
    )
    obl.review_finding(c, eng.id, f["id"], "confirmed", "ok", f["row_version"])
    for days in (30, 60):  # one ended by its renewal, one open
        risk = retests.RiskInput(
            owner="Head of IT", reason="later", until=utcnow().date() + timedelta(days=days)
        )
        retests.accept_risk(c, eng.id, f["id"], risk)
    agent = helpers.ctx(c.paths, "agent:claude-code")
    other = obl.list_obligations(c, eng.id, control_id="WEBAPI-ERROR-HANDLING")["items"][0]
    p = obl.submit_attempt_proposal(
        agent,
        eng.id,
        other["id"],
        obl.AttemptInput.model_validate({"outcome": "inconclusive", "summary": "agent"}),
    )
    obl.accept_attempt_proposal(c, eng.id, p["attempt_id"], other["row_version"])
    proposals.create_proposal(
        agent,
        eng.id,
        proposals.ProposalInput(kind="review_note", subject_id=other["id"], text="check again"),
    )
    # Phase 5 history: a revised capture creates versions, change records and triage tasks.
    revised = imp.import_file(c, eng.id, FIXTURES / "web-a-revised.har")
    assert revised["history"]["change_records"] > 0
    t = tasks.list_tasks(c, eng.id, kind="triage_change")["items"][0]
    tasks.claim(agent, eng.id, t["id"])
    return c, eng.id


def snapshot(c: ServiceContext, eid: str) -> dict[str, Any]:
    data = archive.collect(c.conn, eid)
    keyed = {}
    for name, rows in data.items():
        if name in ("actor", "program", "control_pack", "control_template"):
            continue
        keyed[name] = sorted(
            json.dumps({k: v for k, v in r.items() if k not in ("workspace_id",)}, sort_keys=True)
            for r in rows
        )
    cov = obl.coverage(c, eid)
    cov.pop("snapshot_at")
    keyed["coverage"] = [json.dumps(cov, sort_keys=True)]
    return keyed


def test_export_restore_roundtrip_is_identical(tmp_path: Path) -> None:
    c, eid = rich_engagement()
    out = tmp_path / "eng.rticx"
    exported = port.export_engagement(c, eid, out)
    assert out.stat().st_mode & 0o777 == 0o600
    assert all(exported["tables"][t] > 0 for t in archive.TABLE_NAMES), exported["tables"]

    # Restore as a different human, so every archived actor id is carried over unchanged.
    target = helpers.ctx(helpers.workspace("restored"), "human:restorer")
    report = port.restore_archive(target, out)
    assert report["verified"], report
    assert report["remapped"] == {}
    assert report["evidence_checked"] > 0 and not report["evidence_hash_failures"]

    before, after = snapshot(c, eid), snapshot(target, eid)
    # audit_event gains the restore event in the target; everything else is identical.
    restore_events = [e for e in after["audit_event"] if '"archive.restore"' in e]
    assert len(restore_events) == 1
    after["audit_event"] = [e for e in after["audit_event"] if e not in restore_events]
    before["audit_event"] = [e for e in before["audit_event"] if '"archive.export"' not in e]
    assert before == after

    # The restored record works without the original workspace or any AI conversation.
    assert scope_svc.classify(target, eid, "admin.example.test").decision.value == "deny"
    assert scope_svc.get_version(target, eid, "draft").version_no == 3
    assert [v.status.value for v in scope_svc.list_versions(target, eid)] == [
        "superseded",
        "approved",
        "draft",
    ]
    assert inv.search(target, eid, "GetUser")["items"]

    with pytest.raises(Conflict):
        port.restore_archive(target, out)


def test_restore_remaps_existing_actor(tmp_path: Path) -> None:
    c, eid = rich_engagement()
    out = tmp_path / "eng.rticx"
    port.export_engagement(c, eid, out)
    target = helpers.ctx(helpers.workspace("t2"), "human:alice")  # same name, different id
    assert target.actor.id != c.actor.id
    report = port.restore_archive(target, out)
    assert report["verified"] and report["remapped"]["actor"] >= 1
    eng = target.engagement(eid)
    assert eng.approvers == ("human:alice",)


def _rewrite(src: Path, dst: Path, mutate: Any) -> None:
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            result = mutate(info.filename, data)
            if result is not None:
                zout.writestr(result[0], result[1])


@pytest.mark.parametrize("case", ["tamper", "traversal", "extra", "manifest", "bomb"])
def test_malicious_archives_rejected(tmp_path: Path, case: str) -> None:
    c, eid = rich_engagement()
    good = tmp_path / "good.rticx"
    port.export_engagement(c, eid, good)
    bad = tmp_path / "bad.rticx"
    if case == "tamper":
        _rewrite(
            good,
            bad,
            lambda n, d: (
                n,
                d.replace(b"SOW-TEST-001", b"SOW-EVIL-001") if n == "data/engagement.jsonl" else d,
            ),
        )
    elif case == "traversal":
        _rewrite(good, bad, lambda n, d: ("../../evil.jsonl" if n == "data/asset.jsonl" else n, d))
    elif case == "extra":
        _rewrite(good, bad, lambda n, d: (n, d))
        with zipfile.ZipFile(bad, "a") as z:
            z.writestr("plugin.py", "import os")
    elif case == "manifest":
        _rewrite(
            good,
            bad,
            lambda n, d: (
                n,
                d.replace(b'"format_version": %d' % archive.FORMAT_VERSION, b'"format_version": 99')
                if n == "manifest.json"
                else d,
            ),
        )
    else:
        _rewrite(good, bad, lambda n, d: (n, d))
        with zipfile.ZipFile(bad, "a", zipfile.ZIP_DEFLATED) as z:
            z.writestr("data/zz.jsonl", b"\n" * (5 * 1024 * 1024))
    target = helpers.ctx(helpers.workspace("victim"))
    with pytest.raises(ValidationFailed, match="archive rejected"):
        port.restore_archive(target, bad)
    assert target.conn.execute("SELECT count(*) FROM engagement").fetchone()[0] == 0


def test_archive_has_no_plaintext_secrets(tmp_path: Path) -> None:
    c, eid = rich_engagement()
    out = tmp_path / "eng.rticx"
    port.export_engagement(c, eid, out)
    with zipfile.ZipFile(out) as z:
        for name in z.namelist():
            assert b"rticfake" not in z.read(name).lower(), name


def test_export_and_backup_are_human_only(tmp_path: Path) -> None:
    c, eid = rich_engagement()
    agent = helpers.ctx(c.paths, "agent:claude-code")
    with pytest.raises(PermissionDenied):
        port.export_engagement(agent, eid, tmp_path / "x.rticx")
    with pytest.raises(PermissionDenied):
        port.backup_workspace(agent, tmp_path / "b")
    with pytest.raises(PermissionDenied):
        port.restore_archive(agent, tmp_path / "x.rticx")
    assert not (tmp_path / "x.rticx").exists()


def test_export_refuses_overwrite(tmp_path: Path) -> None:
    c, eid = rich_engagement()
    out = tmp_path / "eng.rticx"
    port.export_engagement(c, eid, out)
    with pytest.raises(Conflict):
        port.export_engagement(c, eid, out)
    port.export_engagement(c, eid, out, overwrite=True)


def test_backup_and_restore_backup(tmp_path: Path) -> None:
    c, eid = rich_engagement()
    bdir = tmp_path / "backup-1"
    b = port.backup_workspace(c, bdir)
    assert b["counts"]["engagement"] == 1 and (bdir / "redaction.key").exists()
    restored_paths = helpers.workspace_paths_only("from-backup")
    result = port.restore_backup(bdir, restored_paths)
    assert result["verified"] and result["pending_migrations"] == []
    r = helpers.ctx(restored_paths)
    restored, original = snapshot(r, eid), snapshot(c, eid)
    # The source logged the backup after the snapshot was taken; everything else is identical.
    original["audit_event"] = [e for e in original["audit_event"] if '"workspace.backup"' not in e]
    assert restored == original
    assert (restored_paths.root / "redaction.key").read_bytes() == (
        c.paths.root / "redaction.key"
    ).read_bytes()
    with pytest.raises(Conflict):
        port.restore_backup(bdir, restored_paths)
    (bdir / "rtic.db").write_bytes((bdir / "rtic.db").read_bytes() + b"x")
    with pytest.raises(ValidationFailed, match="hash mismatch"):
        port.restore_backup(bdir, helpers.workspace_paths_only("other"))


def test_format_v1_archive_still_restores(tmp_path: Path) -> None:
    """Archives written before the history tables existed restore with those tables empty."""
    c = helpers.ctx(helpers.workspace("v1src"))
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",))
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    good = tmp_path / "v2.rticx"
    port.export_engagement(c, eng.id, good)
    old = tmp_path / "v1.rticx"
    later = set().union(*archive.ADDED_IN.values())  # tables added after format v1
    dropped = {f"data/{n}.jsonl" for n in later}

    def to_v1(name: str, data: bytes) -> tuple[str, bytes] | None:
        if name in dropped:
            return None
        if name == "data/subject_version.jsonl":
            return None
        if name == "manifest.json":
            m = json.loads(data)
            m["format_version"] = 1
            m["schema_version"] = 4
            for n in later:
                m["tables"].pop(n)
            return name, json.dumps(m).encode()
        return name, data

    # A v1 archive has no subject versions, so obligations/attempts cannot reference them.
    _rewrite(good, old, to_v1)
    target = helpers.ctx(helpers.workspace("v1dst"))
    report = port.restore_archive(target, old)
    assert report["verified"], report
    assert target.conn.execute("SELECT count(*) FROM subject_version").fetchone()[0] == 0
    assert target.conn.execute("SELECT count(*) FROM operation").fetchone()[0] > 0
