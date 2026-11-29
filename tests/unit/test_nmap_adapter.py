"""nmap XML adapter: genuine nmap 7.98 output and hostile XML."""

from __future__ import annotations

import contextlib
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from rtic.application.watch import detect_format
from rtic.ingestion.base import AdapterError, ServiceObservation
from rtic.ingestion.nmap import NmapAdapter

GENUINE = (
    Path(__file__).resolve().parents[2]
    / "fixtures"
    / "genuine"
    / "nmap-7.98"
    / "scan-loopback-services.xml"
)


def parse(data: bytes) -> tuple[list[ServiceObservation], list[str]]:
    a = NmapAdapter()
    out = list(a.parse(data))
    assert all(isinstance(o, ServiceObservation) for o in out)
    return out, a.notes  # type: ignore[return-value]


def test_genuine_nmap_scan() -> None:
    out, notes = parse(GENUINE.read_bytes())
    by_port = {o.port: o for o in out}
    assert set(by_port) == {12121, 12222, 16379, 18080, 18443}
    ssh = by_port[12222]
    assert (ssh.service_name, ssh.product, ssh.version) == (
        "ssh",
        "OpenSSH",
        "9.6p1 Ubuntu 3ubuntu13",
    )
    assert (by_port[12121].service_name, by_port[12121].product) == ("ftp", "vsftpd")
    assert by_port[18443].tls and by_port[18443].service_name is None  # TLS seen, service unknown
    assert by_port[16379].service_name is None and by_port[16379].product is None
    assert all(o.transport == "tcp" and o.host == "127.0.0.1" for o in out)
    assert all(o.observed_at and o.observed_at.endswith("Z") for o in out)
    assert ssh.hostnames == ("localhost",) and ssh.scanner == "nmap 7.98"
    assert notes == ["1 closed or filtered port(s) not imported (not open)"]
    # Raw service fingerprints are never carried into observations.
    assert not any("SF-Port" in repr(o) for o in out)
    assert detect_format(GENUINE, GENUINE.read_bytes()[:4096]) == "nmap"


def _doc(hosts: str, prolog: str = "") -> bytes:
    root = '<nmaprun scanner="nmap" version="7.98">'
    return f'<?xml version="1.0"?>{prolog}{root}{hosts}</nmaprun>'.encode()


HOST = (
    '<host starttime="1795950300"><status state="{state}"/>'
    '<address addr="{addr}" addrtype="{family}"/>'
    '<hostnames><hostname name="{name}" type="user"/>'
    '<hostname name="rev.example.test" type="PTR"/></hostnames>'
    '<ports><port protocol="tcp" portid="443"><state state="open"/>'
    '<service name="https" product="nginx" version="1.24.0" tunnel="ssl">'
    "<cpe>cpe:/a:nginx:nginx:1.24.0</cpe></service></port>"
    '<port protocol="udp" portid="161"><state state="open|filtered"/><service name="snmp"/></port>'
    "</ports></host>"
)


def test_user_hostname_wins_and_down_hosts_are_skipped() -> None:
    up = HOST.format(state="up", addr="192.0.2.10", family="ipv4", name="app.example.test")
    down = HOST.format(state="down", addr="192.0.2.11", family="ipv4", name="down.example.test")
    out, notes = parse(_doc(up + down))
    (svc,) = out
    assert svc.host == "app.example.test" and svc.addresses == ("192.0.2.10",)
    assert svc.tls and svc.cpes == ("cpe:/a:nginx:nginx:1.24.0",)
    assert notes == [
        "1 closed or filtered port(s) not imported (not open)"
    ]  # open|filtered is not open


def test_ipv6_address_without_hostname() -> None:
    host = HOST.format(state="up", addr="2001:db8::10", family="ipv6", name="x").replace(
        '<hostname name="x" type="user"/>', ""
    )
    (svc,), _ = parse(_doc(host))
    assert svc.host == "2001:db8::10"


@pytest.mark.parametrize(
    ("prolog", "body"),
    [
        ('<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>', "<host>&x;</host>"),
        ('<!DOCTYPE nmaprun [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>', "<host>&b;</host>"),
    ],
)
def test_entities_are_refused(prolog: str, body: str) -> None:
    with pytest.raises(AdapterError, match="refused"):
        parse(_doc(body, prolog))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"<items></items>", "<nmaprun>"),
        (b"<nmaprun><host>", "not well-formed"),
        (b"", "not well-formed"),
    ],
)
def test_wrong_or_broken_xml(data: bytes, message: str) -> None:
    with pytest.raises(AdapterError, match=message):
        parse(data)


@given(st.binary(max_size=400))
def test_fuzzed_bytes_never_crash(data: bytes) -> None:
    with contextlib.suppress(AdapterError):
        list(NmapAdapter().parse(data))
