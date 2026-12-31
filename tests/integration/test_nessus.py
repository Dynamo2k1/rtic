"""Nessus: open ports become services, rated items become results, the policy is never read."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import inventory
from rtic.application import scanner_results as sr
from rtic.application.context import ServiceContext
from rtic.application.watch import detect_format
from rtic.errors import ValidationFailed

FIXTURES = Path(__file__).parents[2] / "fixtures"
FIX = FIXTURES / "synthetic" / "nessus-a.nessus"


def workspace(*includes: str) -> tuple[ServiceContext, str]:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes or ("192.0.2.0/24",), ())
    return c, eng.id


def load(c: ServiceContext, eid: str, tmp_path: Path, text: str) -> dict[str, Any]:
    p = tmp_path / "scan.nessus"
    p.write_text(text)
    return imp.import_file(c, eid, p, adapter="nessus")


def results(c: ServiceContext, eid: str) -> dict[str, dict[str, Any]]:
    return {r["rule_id"]: r for r in sr.list_results(c, eid)["items"]}


def services(c: ServiceContext, eid: str) -> dict[int, dict[str, Any]]:
    return {i["port"]: i for i in inventory.list_interfaces(c, eid)["items"]}


def test_rated_items_are_results_and_the_rest_is_counted() -> None:
    c, eid = workspace()
    s = imp.import_file(c, eid, FIX, adapter="nessus")
    got = results(c, eid)
    assert set(got) == {"900001", "900002"}
    old = got["900002"]
    assert (old["severity"], old["target"], old["cve_ids"]) == (
        "critical",
        "192.0.2.30",
        ["CVE-2026-00001", "CVE-2026-00002"],
    )
    assert old["cvss"]["score"] == 9.8
    tls = got["900001"]
    assert (tls["target"], tls["severity"], tls["cwe_id"]) == (
        "192.0.2.30:443",
        "medium",
        "CWE-327",
    )
    assert tls["interface_id"] == services(c, eid)[443]["id"]
    warnings = " ".join(s["warnings"])
    assert "3 informational item(s)" in warnings and "1 compliance item(s)" in warnings
    assert "1 of 1 host(s) were scanned without a login" in warnings


def test_open_ports_become_services_without_guessing() -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="nessus")
    got = services(c, eid)
    assert set(got) == {22, 443, 8443}
    assert (got[443]["service_name"], bool(got[443]["tls"])) == ("http", True)
    assert got[22]["service_name"] == "ssh"
    assert got[8443]["service_name"] is None  # "pcsync-https?" is a guess from the port number


def test_the_policy_and_raw_output_never_reach_the_database() -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="nessus")
    dump = "\n".join(c.conn.iterdump())
    for secret in ("Policy-Pw", "Output-Tok", "Actual-Value", "svc-synthetic-scan", "user-jane"):
        assert secret not in dump, secret
    evidence = [json.loads(r[0]) for r in c.conn.execute("SELECT content FROM evidence_artifact")]
    versions = [e["result"]["versions"] for e in evidence if e.get("result", {}).get("versions")]
    assert versions == [["Installed version: 2.3.0", "Fixed version: 2.4.1"]]


def test_nessus_never_erases_what_nmap_identified(tmp_path: Path) -> None:
    c, eid = workspace("127.0.0.1")
    scan = FIXTURES / "genuine" / "nmap-7.98" / "scan-loopback-services.xml"
    imp.import_file(c, eid, scan, adapter="nmap")
    before = services(c, eid)
    port = next(p for p, i in before.items() if i["version"])
    text = FIX.read_text().replace("192.0.2.30", "127.0.0.1").replace('"443"', f'"{port}"')
    s = load(c, eid, tmp_path, text)
    after = services(c, eid)[port]
    for k in ("service_name", "product", "version", "tls", "scheme"):
        assert after[k] == before[port][k], k
    assert s["history"]["obligations_marked_stale"] == 0


def test_scope_decides_on_every_host(tmp_path: Path) -> None:
    c, eid = workspace("198.51.100.0/24")
    s = imp.import_file(c, eid, FIX, adapter="nessus")
    assert s["accepted"] == 0 and s["quarantined"] == 5 and results(c, eid) == {}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("<NessusClientData_v2><Policy/></NessusClientData_v2>", "no report"),
        ("<NessusClientData><Report/></NessusClientData>", "version 1"),
        ("<other/>", "not a Nessus"),
        ("<NessusClientData_v2><Report>", "well-formed"),
        (
            '<!DOCTYPE x [<!ENTITY a "b">]><NessusClientData_v2><Report>&a;</Report>'
            "</NessusClientData_v2>",
            "refused",
        ),
    ],
)
def test_unusable_files_import_nothing(tmp_path: Path, text: str, message: str) -> None:
    c, eid = workspace()
    with pytest.raises(ValidationFailed, match=message):
        load(c, eid, tmp_path, text)


def test_odd_items_do_not_stop_the_import(tmp_path: Path) -> None:
    c, eid = workspace()
    text = FIX.read_text().replace(
        'port="0" svc_name="general" protocol="tcp" severity="4"', 'port="x" severity="9"'
    )
    s = load(c, eid, tmp_path, text)
    assert set(results(c, eid)) == {"900001"} and s["rejected"] == 1


def test_the_watch_folder_recognizes_nessus() -> None:
    head = FIX.read_bytes()[:4096]
    assert detect_format(Path("scan.nessus"), head) == "nessus"
    assert detect_format(Path("scan.xml"), head) == "nessus"
    assert detect_format(Path("scan.nessus"), b"text") is None


def test_a_host_with_nothing_to_report_is_said_and_not_an_error(tmp_path: Path) -> None:
    c, eid = workspace()
    text = (
        '<NessusClientData_v2><Report name="x"><ReportHost name="192.0.2.9"><ReportItem port="0"'
        ' svc_name="general" protocol="tcp" severity="0" pluginID="10180" pluginName="Ping"'
        ' pluginFamily="Port scanners"/></ReportHost></Report></NessusClientData_v2>'
    )
    s = load(c, eid, tmp_path, text)
    assert s["accepted"] == 0 and "1 informational item(s)" in " ".join(s["warnings"])
