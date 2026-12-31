"""Nessus adapter (``.nessus`` files, format version 2).

- **Results:** each item that Nessus rated low or higher becomes a scanner result. Informational
  items and compliance checks are counted.
- **Services:** each port that an item names is an open port. Nessus says little about the service,
  so an import never replaces what a service scan (nmap) identified.
- **Never read:** the ``Policy`` part (it can hold passwords in clear text), attachments, compliance
  values and the account names used for the scan. From the raw plugin output only installed and
  fixed version numbers are kept.

Parsed with ``defusedxml``; entity declarations and external references are refused.
"""

from __future__ import annotations

import io
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from xml.etree.ElementTree import ParseError

import defusedxml
import defusedxml.ElementTree as safe_et

from rtic.domain import cvss
from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    NO_ROWS,
    AdapterError,
    AdapterInfo,
    RejectedRow,
    ScannerResult,
    ServiceObservation,
    canonical_sha256,
)

INFO = AdapterInfo(
    name="nessus",
    version="1",
    formats=("Nessus export (.nessus, format version 2)",),
    supported_versions="NessusClientData_v2; field names from Tenable's format document and "
    "published files",
    provenance_fields=("pluginID", "port", "protocol", "ReportHost name", "HOST_END_TIMESTAMP"),
    redaction="the policy, attachments, compliance values and login names are never read; of the "
    "plugin output only version numbers are kept",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} entries",
    limitations=(
        "informational items and compliance checks are counted, not imported",
        "the severity is the one in the file; which CVSS version it is based on is a Nessus "
        "setting that the file does not state",
        "CVSS 2 and 3.0 vectors are kept as text, not scored",
        "a service name that Nessus guessed from the port number is kept as unknown",
    ),
)

_SEVERITY = {1: "low", 2: "medium", 3: "high", 4: "critical"}
# Nessus service names that nmap, and so the control packs, spell differently.
_SERVICE = {
    "www": "http",
    "cifs": "microsoft-ds",
    "smb": "netbios-ssn",
    "msrdp": "ms-wbt-server",
    "dns": "domain",
    "epmap": "msrpc",
    "dce-rpc": "msrpc",
    "mssql": "ms-sql-s",
    "rpc-portmapper": "rpcbind",
}
_TLS_PLUGINS = frozenset({"10863", "21643", "56984"})  # certificate, cipher suites, versions
_VERSION_LINE = re.compile(
    r"^[ \t]*(Installed version|Fixed version|Reported version|Installed package|Should be)"
    r"[ \t]*:[ \t]*(\S.{0,199})$",
    re.M,
)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def _text(item: Any, tag: str) -> str:
    """Never cut here: the importer redacts first and cuts afterwards."""
    return (item.findtext(tag) or "").strip()


def _number(value: str | None, high: int) -> int | None:
    ok = value is not None and value.isascii() and value.isdigit() and len(value) <= 12
    number = int(value) if ok and value else None
    return number if number is not None and number <= high else None


class NessusAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | ServiceObservation | ScannerResult]:
        self.notes = []
        self.informational = self.compliance = self.hosts = self.without_login = 0
        self.index = 0
        try:
            yield from self._parse(data)
        except defusedxml.DefusedXmlException as exc:
            raise AdapterError(f"XML refused by safe parser ({type(exc).__name__})") from exc
        except ParseError as exc:
            raise AdapterError("not well-formed XML") from exc
        if not self.hosts:
            raise AdapterError(NO_ROWS)
        for n, text in (
            (self.informational, "informational item(s) not imported as results"),
            (self.compliance, "compliance item(s) not imported"),
        ):
            if n:
                self.notes.append(f"{n} {text}")
        if self.without_login:
            self.notes.append(
                f"{self.without_login} of {self.hosts} host(s) were scanned without a login;"
                " missing patches and local settings are mostly invisible there"
            )

    def _parse(self, data: bytes) -> Iterator[RejectedRow | ServiceObservation | ScannerResult]:
        events = safe_et.iterparse(
            io.BytesIO(data),
            events=("start", "end"),
            forbid_dtd=False,
            forbid_entities=True,
            forbid_external=True,
        )
        root: Any = None
        report = False
        for event, elem in events:
            if root is None:
                root = elem
                if elem.tag == "NessusClientData":
                    raise AdapterError("Nessus format version 1 is not supported; export again")
                if elem.tag != "NessusClientData_v2":
                    raise AdapterError(
                        "not a Nessus file: root element must be NessusClientData_v2"
                    )
            elif event == "start":
                report = report or elem.tag == "Report"
            elif elem.tag == "ReportHost":
                yield from self._host(elem)
                elem.clear()
            elif elem.tag in ("Policy", "Report"):
                elem.clear()
        if not report:
            raise AdapterError("the file has a policy but no report (nothing imported)")

    def _next(self) -> int:
        if self.index >= self.max_entries:
            raise AdapterError(f"file has more than {self.max_entries} entries")
        self.index += 1
        return self.index - 1

    def _host(self, host: Any) -> Iterator[RejectedRow | ServiceObservation | ScannerResult]:
        self.hosts += 1
        name = (host.get("name") or "").strip()[:253]
        tags = {
            t.get("name"): (t.text or "").strip()
            for t in host.findall("HostProperties/tag")
            if t.get("name")
            in (
                "host-ip",
                "host-fqdn",
                "HOST_START_TIMESTAMP",
                "HOST_END_TIMESTAMP",
                "Credentialed_Scan",
            )
        }
        name = name or tags.get("host-ip", "")
        if not name:
            yield RejectedRow(self._next(), "host without a name")
            return
        self.without_login += tags.get("Credentialed_Scan", "").lower() == "false"
        seconds = _number(tags.get("HOST_END_TIMESTAMP"), 32_503_680_000) or _number(
            tags.get("HOST_START_TIMESTAMP"), 32_503_680_000
        )
        when = (
            datetime.fromtimestamp(seconds, UTC).isoformat().replace("+00:00", "Z")
            if seconds
            else None
        )
        items = host.findall("ReportItem")
        yield from self._services(name, tags, when, items)
        for item in items:
            severity = _number(item.get("severity"), 4)
            port = _number(item.get("port"), 65535)
            plugin = _number(item.get("pluginID"), 10**10)
            if item.get("pluginFamily") == "Policy Compliance":
                self.compliance += 1
            elif severity is None or port is None or plugin is None:
                yield RejectedRow(self._next(), "item without a usable port, severity or plugin ID")
            elif severity == 0:
                self.informational += 1
            else:
                yield self._result(item, name, when, port, str(plugin), severity)

    def _services(
        self, name: str, tags: dict[str, str], when: str | None, items: list[Any]
    ) -> Iterator[ServiceObservation]:
        ports: dict[tuple[str, int], dict[str, Any]] = {}
        for item in items:
            port, transport = _number(item.get("port"), 65535), item.get("protocol")
            if not port or transport not in ("tcp", "udp", "sctp"):
                continue
            seen = ports.setdefault((transport, port), {"service": None, "tls": False})
            service = (item.get("svc_name") or "").strip().lower()[:100]
            if service and not service.endswith("?") and service not in ("unknown", "general"):
                seen["service"] = seen["service"] or _SERVICE.get(service, service)
            seen["tls"] = seen["tls"] or item.get("pluginID") in _TLS_PLUGINS
        for (transport, port), seen in ports.items():
            fields = {"host": name, "transport": transport, "port": port, **seen}
            sha, size = canonical_sha256(fields)
            yield ServiceObservation(
                index=self._next(),
                source_key=f"nessus:{transport}/{port}@{name}",
                original_sha256=sha,
                original_size=size,
                host=name,
                addresses=tuple(x[:100] for x in [tags.get("host-ip", "")] if x),
                hostnames=tuple(x[:253] for x in [tags.get("host-fqdn", "")] if x),
                transport=transport,
                port=port,
                state="open",
                service_name=seen["service"],
                tls=seen["tls"],
                observed_at=when,
                scanner="Nessus",
                port_only=True,
            )

    def _result(
        self, item: Any, name: str, when: str | None, port: int, plugin: str, severity: int
    ) -> ScannerResult:
        transport = (item.get("protocol") or "")[:10]
        reported = [_text(item, k) for k in ("cvss4_vector", "cvss3_vector", "cvss_vector")]
        vector = None
        for text in reported[:2]:
            try:
                vector = vector or cvss.parse(text).vector
            except ValueError:
                continue  # missing, or CVSS 3.0; the text stays in the evidence
        output = item.findtext("plugin_output") or ""
        fields = {
            "host": name,
            "port": port,
            "attributes": dict(item.attrib),
            "children": [[c.tag, c.text or ""] for c in item],
        }
        sha, size = canonical_sha256(fields)
        cwes = [f"CWE-{c.text.strip()}" for c in item.findall("cwe") if _number(c.text, 10**5)]
        host = f"[{name}]" if ":" in name else name
        return ScannerResult(
            index=self._next(),
            source_key=f"nessus:{plugin}:{transport}/{port}@{name}",
            original_sha256=sha,
            original_size=size,
            tool="nessus",
            recipe="nessus/1",
            rule_id=plugin,
            title=(item.get("pluginName") or f"Plugin {plugin}").strip(),
            target=f"{host}:{port}" if port else name,
            matcher=transport if port else "",
            severity=_SEVERITY[severity],
            cvss_vector=vector,
            cwe_id=cwes[0] if cwes else None,
            cve_ids=tuple(
                t for c in item.findall("cve")[:200] if _CVE.fullmatch(t := (c.text or "").strip())
            ),
            description="\n\n".join(
                x for x in (_text(item, "synopsis"), _text(item, "description")) if x
            ),
            remediation=_text(item, "solution"),
            detail={
                "family": item.get("pluginFamily") or "",
                "versions": [f"{k}: {v.strip()}" for k, v in _VERSION_LINE.findall(output)][:20],
                "risk_factor": _text(item, "risk_factor"),
                "vpr_score": _text(item, "vpr_score"),
                "exploit_available": _text(item, "exploit_available"),
                "patch_published": _text(item, "patch_publication_date"),
                "references": _text(item, "see_also").split()[:20],
                "reported_cvss": [x for x in reported if x],
                "weaknesses": cwes[:20],
            },
            observed_at=when,
        )
