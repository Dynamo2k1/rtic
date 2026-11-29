"""nmap XML adapter (``nmap -oX``).

Each open port of each host becomes a ``ServiceObservation``. Closed and filtered ports are counted
but never imported: they are not attack surface you assess, and a filtered port says nothing about
the service. Safety and minimization:

- Parsed with ``defusedxml``. Entity declarations and external references are refused. nmap's own
  ``<!DOCTYPE nmaprun>`` and ``<?xml-stylesheet?>`` are accepted and ignored.
- Streaming parse; each host element is cleared after use.
- Not imported: ``servicefp`` fingerprints (raw bytes returned by the service, which may contain
  anything), NSE ``script`` output, OS guesses, traceroute and the scan's command line.
- Verified against genuine nmap 7.98 output of synthetic loopback services
  (fixtures/genuine/nmap-7.98/).
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from xml.etree.ElementTree import ParseError

import defusedxml
import defusedxml.ElementTree as safe_et

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    AdapterError,
    AdapterInfo,
    RejectedRow,
    ServiceObservation,
    canonical_sha256,
)

INFO = AdapterInfo(
    name="nmap",
    version="1",
    formats=("nmap XML (-oX)",),
    supported_versions="nmaprun XML output version 1.05 (nmap 7.x); verified with nmap 7.98",
    provenance_fields=("nmaprun@version", "host@starttime", "port@protocol/portid"),
    redaction="service fingerprints, script output, OS guesses and the scan command line are not "
    "stored; product, version and extra info are scrubbed by the redaction policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} open ports",
    limitations=(
        "only open ports are imported; closed and filtered ports are counted in a warning",
        "a service nmap could not identify is kept as unknown, never guessed from the port number",
        "hosts are named by the user-supplied hostname when the scan targeted one, else by IP; "
        "reverse-DNS names are recorded but not used for scope",
        "UDP results depend on how nmap was run (-sU needs privileges); open|filtered is not open",
    ),
)

_MAX_TEXT = 200


def _text(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value[:_MAX_TEXT] if value else None


class NmapAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        # File-level notes for the import summary (not entries, so never counted as rejected).
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | ServiceObservation]:
        self.notes = []
        try:
            yield from self._parse(data)
        except defusedxml.EntitiesForbidden as exc:
            raise AdapterError("XML declares entities; refused (entity expansion/XXE)") from exc
        except defusedxml.ExternalReferenceForbidden as exc:
            raise AdapterError("XML references external resources; refused") from exc
        except defusedxml.DefusedXmlException as exc:
            raise AdapterError(f"XML refused by safe parser ({type(exc).__name__})") from exc
        except ParseError as exc:
            line = getattr(exc, "position", (None,))[0]
            raise AdapterError("not well-formed XML" + (f" (line {line})" if line else "")) from exc

    def _parse(self, data: bytes) -> Iterator[RejectedRow | ServiceObservation]:
        events = safe_et.iterparse(
            io.BytesIO(data),
            events=("start", "end"),
            forbid_dtd=False,
            forbid_entities=True,
            forbid_external=True,
        )
        root: Any = None
        scanner = ""
        index = 0
        not_open = 0
        for event, elem in events:
            if root is None:
                root = elem
                if elem.tag != "nmaprun":
                    raise AdapterError("not an nmap XML file: root element must be <nmaprun>")
                scanner = f"nmap {_text(elem.get('version')) or '?'}"
                continue
            if event != "end" or elem.tag != "host":
                continue
            for item in self._host(elem, scanner, index):
                if isinstance(item, int):
                    not_open += item
                    continue
                if index >= self.max_entries:
                    raise AdapterError(f"scan has more than {self.max_entries} open ports")
                yield item
                index += 1
            elem.clear()
            root.clear()
        if root is None:
            raise AdapterError("empty XML document")
        if not_open:
            self.notes.append(f"{not_open} closed or filtered port(s) not imported (not open)")

    def _host(self, host: Any, scanner: str, start: int) -> Iterator[ServiceObservation | int]:
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            return
        addresses = tuple(
            a.get("addr", "")[:100]
            for a in host.findall("address")
            if a.get("addrtype") in ("ipv4", "ipv6") and a.get("addr")
        )
        names = [
            (h.get("name", "")[:253], h.get("type", ""))
            for h in host.findall("hostnames/hostname")
            if h.get("name")
        ]
        user_names = [n for n, t in names if t == "user"]
        target = user_names[0] if user_names else (addresses[0] if addresses else "")
        if not target:
            return
        observed_at = None
        started = host.get("starttime")
        if started and started.isdigit():
            observed_at = (
                datetime.fromtimestamp(int(started), UTC).isoformat().replace("+00:00", "Z")
            )
        offset = 0
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            state = state_el.get("state", "") if state_el is not None else ""
            if state != "open":
                yield 1
                continue
            try:
                number = int(port.get("portid", ""))
            except ValueError:
                continue
            transport = port.get("protocol", "")
            if transport not in ("tcp", "udp", "sctp") or not 1 <= number <= 65535:
                continue
            svc = port.find("service")
            name = _text(svc.get("name")) if svc is not None else None
            fields = {
                "host": target,
                "addresses": list(addresses),
                "transport": transport,
                "port": number,
                "state": state,
                "service": None
                if svc is None
                else {
                    k: _text(svc.get(k))
                    for k in ("name", "product", "version", "extrainfo", "tunnel")
                },
                "cpe": sorted(
                    _text(c.text) or "" for c in (svc.findall("cpe") if svc is not None else [])
                ),
            }
            sha, size = canonical_sha256(fields)
            yield ServiceObservation(
                index=start + offset,
                source_key=f"nmap:{transport}/{number}@{target}",
                original_sha256=sha,
                original_size=size,
                host=target,
                addresses=addresses,
                hostnames=tuple(n for n, _ in names),
                transport=transport,
                port=number,
                state=state,
                service_name=None if name in (None, "unknown") else name,
                product=_text(svc.get("product")) if svc is not None else None,
                version=_text(svc.get("version")) if svc is not None else None,
                extrainfo=_text(svc.get("extrainfo")) if svc is not None else None,
                tls=svc is not None and svc.get("tunnel") == "ssl",
                cpes=tuple(fields["cpe"]),
                observed_at=observed_at,
                scanner=scanner,
            )
            offset += 1
