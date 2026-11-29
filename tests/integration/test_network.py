"""Network services (nmap) and the network control pack, end to end."""

from __future__ import annotations

from pathlib import Path

from test_imports import leak_scan

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scope as scope_svc
from rtic.application.context import ServiceContext

ROOT = Path(__file__).resolve().parents[2] / "fixtures"
SCAN = ROOT / "genuine" / "nmap-7.98" / "scan-loopback-services.xml"


def loopback_engagement(excludes: tuple[str, ...] = ()) -> tuple[ServiceContext, str]:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    scope_svc.create_draft(
        c, eng.id, scope_svc.DraftFields(source_ref="fixtures/genuine/README.md")
    )
    scope_svc.add_rule(
        c, eng.id, scope_svc.AddRule.model_validate({"effect": "include", "value": "127.0.0.1"})
    )
    for value, ports in excludes:
        scope_svc.add_rule(
            c,
            eng.id,
            scope_svc.AddRule.model_validate({"effect": "exclude", "value": value, "ports": ports}),
        )
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)
    return c, eng.id


def test_scan_import_creates_services_with_minimized_evidence() -> None:
    c, eid = loopback_engagement()
    s = imp.import_file(c, eid, SCAN, adapter="nmap")
    assert (s["entries"], s["accepted"], s["rejected"]) == (5, 5, 0)
    assert any("closed or filtered" in w for w in s["warnings"])
    rows = c.conn.execute(
        "SELECT identity_key, kind, transport, port, service_name, product, version, tls,"
        " observation_count FROM interface WHERE engagement_id = ? ORDER BY port",
        (eid,),
    ).fetchall()
    assert [r["identity_key"] for r in rows] == [
        "tcp://127.0.0.1:12121",
        "tcp://127.0.0.1:12222",
        "tcp://127.0.0.1:16379",
        "tcp://127.0.0.1:18080",
        "tcp://127.0.0.1:18443",
    ]
    ssh = rows[1]
    assert (ssh["kind"], ssh["service_name"], ssh["product"]) == (
        "network_service",
        "ssh",
        "OpenSSH",
    )
    assert rows[4]["tls"] == 1 and rows[2]["service_name"] is None
    assert all(r["observation_count"] == 1 for r in rows)
    kinds = {r[0] for r in c.conn.execute("SELECT DISTINCT kind FROM evidence_artifact")}
    assert kinds == {"service_scan"}
    text = "\n".join(r[0] for r in c.conn.execute("SELECT content FROM evidence_artifact"))
    assert "SF-Port" not in text and "servicefp" not in text  # raw fingerprints never stored
    assert "-sV" not in text  # the scan command line is not stored
    assert leak_scan(c.conn) == []
    again = imp.import_file(c, eid, SCAN, adapter="nmap")
    assert again["duplicate_of"] == s["batch_id"]


def test_port_exclusion_quarantines_only_that_service() -> None:
    c, eid = loopback_engagement(excludes=(("127.0.0.1", "16379"),))
    s = imp.import_file(c, eid, SCAN, adapter="nmap")
    assert (s["accepted"], s["quarantined"]) == (4, 1)
    ports = {
        r[0] for r in c.conn.execute("SELECT port FROM interface WHERE engagement_id = ?", (eid,))
    }
    assert 16379 not in ports


def test_network_pack_applicability_is_explained_and_never_guessed() -> None:
    c, eid = loopback_engagement()
    imp.import_file(c, eid, SCAN, adapter="nmap")
    obl.install_builtin(c, "network")
    plan = obl.generate_plan(c, eid, "network")
    assert plan["interfaces_considered"] == 5 and plan["created"] == 5 * 8
    items = obl.list_obligations(c, eid, limit=200)["items"]

    def app(port: int, control: str) -> str:
        (o,) = [
            x
            for x in items
            if x["control_id"] == control and x["interface_key"] == f"tcp://127.0.0.1:{port}"
        ]
        return str(o["applicability"])

    # ssh (identified, with version)
    assert app(12222, "NET-REMOTE-ADMIN") == "applicable"
    assert app(12222, "NET-SOFTWARE-CURRENCY") == "applicable"
    assert app(12222, "NET-CLEARTEXT-PROTOCOL") == "not_applicable"
    assert app(12222, "NET-DATASTORE-EXPOSURE") == "not_applicable"
    # ftp: cleartext and authenticating
    assert app(12121, "NET-CLEARTEXT-PROTOCOL") == "applicable"
    assert app(12121, "NET-DEFAULT-CREDENTIALS") == "applicable"
    # TLS service whose protocol nmap could not identify
    assert app(18443, "NET-TLS-CONFIG") == "applicable"
    assert app(18443, "NET-CLEARTEXT-PROTOCOL") == "not_applicable"
    # unidentified services are unknown, never ruled out
    for control in ("NET-DATASTORE-EXPOSURE", "NET-REMOTE-ADMIN", "NET-DEFAULT-CREDENTIALS"):
        assert app(16379, control) == "unknown", control
    assert app(16379, "NET-SOFTWARE-CURRENCY") == "unknown"
    assert all(x["subject_type"] == "interface" and x["subject_label"] for x in items)
    unknown = next(
        x
        for x in items
        if x["interface_key"].endswith(":16379") and x["control_id"] == "NET-DATASTORE-EXPOSURE"
    )
    assert "could not identify" in unknown["applicability_rationale"]


def test_web_origins_get_tls_and_cleartext_checks_from_the_network_pack() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    imp.import_file(c, eng.id, ROOT / "synthetic" / "web-a.har")
    obl.install_builtin(c, "network")
    obl.generate_plan(c, eng.id, "network")
    items = obl.list_obligations(c, eng.id, limit=200)["items"]
    tls = [x for x in items if x["control_id"] == "NET-TLS-CONFIG"]
    assert tls and all(x["applicability"] == "applicable" for x in tls)  # https origins
    exposure = [x for x in items if x["control_id"] == "NET-SERVICE-EXPOSURE"]
    assert exposure and all(x["applicability"] == "not_applicable" for x in exposure)


def test_service_version_change_makes_conclusions_stale() -> None:
    c, eid = loopback_engagement()
    imp.import_file(c, eid, SCAN, adapter="nmap")
    obl.install_builtin(c, "network")
    obl.generate_plan(c, eid, "network")
    target = next(
        x
        for x in obl.list_obligations(c, eid, limit=200)["items"]
        if x["control_id"] == "NET-SOFTWARE-CURRENCY" and x["interface_key"].endswith(":12222")
    )
    evd = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    obl.record_attempt(
        c,
        eid,
        target["id"],
        obl.AttemptInput.model_validate(
            {"outcome": "no_issue_observed", "summary": "supported version", "evidence_ids": [evd]}
        ),
        target["row_version"],
    )
    upgraded = SCAN.read_text().replace("9.6p1 Ubuntu 3ubuntu13", "9.9p1 Ubuntu 1")
    path = c.paths.root / "rescan.xml"
    path.write_text(upgraded)
    s = imp.import_file(c, eid, path, adapter="nmap")
    assert s["history"]["material_changes"] == 1 and s["history"]["obligations_marked_stale"] >= 1
    after = obl.get_obligation(c, eid, target["id"])
    assert after["freshness"] == "stale"
    (change,) = after["change_records"]
    assert "service version changed: 9.6p1 Ubuntu 3ubuntu13 -> 9.9p1 Ubuntu 1" in change["reason"]
    version = c.conn.execute(
        "SELECT version FROM interface WHERE identity_key = 'tcp://127.0.0.1:12222'"
    ).fetchone()[0]
    assert version == "9.9p1 Ubuntu 1"


def test_reports_include_service_obligations() -> None:
    import csv
    import io

    from rtic.application import reports

    c, eid = loopback_engagement()
    imp.import_file(c, eid, SCAN, adapter="nmap")
    obl.install_builtin(c, "network")
    obl.generate_plan(c, eid, "network")
    data = reports.report_data(c, eid)
    rows = list(csv.DictReader(io.StringIO(reports.render_csv_obligations(data), newline="")))
    assert len(rows) == 40 == data["coverage"]["identified_obligations"]
    ssh = [r for r in rows if r["origin"] == "tcp://127.0.0.1:12222"]
    assert len(ssh) == 8 and all(r["subject_type"] == "interface" for r in ssh)
    assert ssh[0]["service"] == "ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13"
    md = reports.render_report(data, "markdown")
    assert "tcp://127.0.0.1:12222" in md or data["attention"]["issue_observed"]["total"] == 0
