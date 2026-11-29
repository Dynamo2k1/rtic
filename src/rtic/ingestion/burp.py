"""Burp Suite "Save items" XML adapter.

The format is the XML file written by Burp's *Save items* action (Proxy history or Target site
map). It has an ``<items>`` root with one ``<item>`` per exchange, and its children include
``url``, ``method``, ``request`` and ``response``. Requests and responses are raw HTTP messages,
base64-encoded when the ``base64="true"`` attribute is set. PortSwigger does not publish a schema.
The element names come from an open-source consumer of these files (docs/RESEARCH.md). The
format, including the inline DTD and the `<time>` form, was confirmed against genuine exports from
Burp Suite Community 2026.3.3 (fixtures/genuine/, docs/integrations/burp.md).

Safety:

- Parsed with ``defusedxml``. Entity declarations and external references are refused, so XXE and
  entity expansion cannot happen. An internal DTD without entities, which exports may carry, is
  allowed.
- Streaming parse (``iterparse``). Each item is cleared once it is converted.
- Response bodies are hashed and measured, never stored. Burp comments are operator notes and are
  not imported.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit
from xml.etree.ElementTree import ParseError

import defusedxml
import defusedxml.ElementTree as safe_et

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    MAX_BODY_CHARS,
    AdapterError,
    AdapterInfo,
    HttpObservation,
    ParseResult,
    RejectedRow,
    canonical_sha256,
    detect_graphql,
    valid_method,
)

MAX_HEADERS = 1000
_FIELDS = ("time", "url", "host", "port", "protocol", "method", "path", "status")
_STATUS_LINE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})")

INFO = AdapterInfo(
    name="burp",
    version="1",
    formats=("Burp Suite 'Save items' XML",),
    supported_versions="<items>/<item> export with base64-encoded or plain requests and responses",
    provenance_fields=("items@burpVersion", "items@exportTime", "item/time"),
    redaction="headers, cookies, query and body fields per redaction policy; response bodies are "
    "hashed and never stored; item comments are not imported",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} items",
    limitations=(
        "verified with Burp Suite Community 2026.3.3 exports; other versions are untested",
        "<time> is in the exporting machine's local time zone; only UTC/GMT is converted to "
        "ISO 8601, other zones are kept as written",
        "in non-base64 exports Burp alters binary bodies; use the default base64 export",
        "Burp's own <mimetype> classification is ignored; media types come from Content-Type",
        "binary (non-UTF-8) request bodies are hashed but not parsed for parameters",
        "Burp project files (.burp) and scanner issue exports are different formats and are "
        "not supported",
    ),
    observes_exchanges=True,
)


def _decode(elem: Any) -> bytes | None:
    text = elem.text or ""
    if elem.get("base64") == "true":
        try:
            return base64.b64decode("".join(text.split()), validate=True)
        except (binascii.Error, ValueError):
            return None
    return text.encode("utf-8", "surrogatepass")


def _split_message(raw: bytes) -> tuple[bytes, list[tuple[str, str]], bytes]:
    """Split a raw HTTP/1-style message into start line, headers and body."""
    for sep in (b"\r\n\r\n", b"\n\n"):
        head, found, body = raw.partition(sep)
        if found:
            break
    else:
        head, body = raw, b""
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    headers: list[tuple[str, str]] = []
    for line in lines[1 : MAX_HEADERS + 1]:
        name, colon, value = line.partition(b":")
        if not colon or not name.strip() or name[:1] in (b" ", b"\t"):
            continue  # malformed or obsolete folded line
        headers.append(
            (
                name.strip().decode("latin-1")[:512],
                value.strip().decode("utf-8", "replace")[:8192],
            )
        )
    return lines[0] if lines else b"", headers, body


def _header(headers: list[tuple[str, str]], name: str) -> str | None:
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def _time(text: str | None) -> str | None:
    if not text or len(text) > 64:
        return None
    try:
        parsed = datetime.strptime(text.strip(), "%a %b %d %H:%M:%S %Z %Y")
    except ValueError:
        return text.strip()  # kept as written; never guessed
    if text.strip().split()[-2] in ("UTC", "GMT"):
        return parsed.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")
    return text.strip()


class BurpAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries

    def parse(self, data: bytes) -> Iterator[ParseResult]:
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

    def _parse(self, data: bytes) -> Iterator[ParseResult]:
        events = safe_et.iterparse(
            io.BytesIO(data),
            events=("start", "end"),
            forbid_dtd=False,
            forbid_entities=True,
            forbid_external=True,
        )
        root: Any = None
        index = 0
        for event, elem in events:
            if root is None:
                root = elem
                if elem.tag != "items":
                    raise AdapterError("not a Burp items export: root element must be <items>")
                continue
            if event != "end" or elem.tag != "item":
                continue
            if index >= self.max_entries:
                raise AdapterError(f"export has more than {self.max_entries} items")
            yield self._item(index, elem)
            index += 1
            elem.clear()
            root.clear()  # drop references to processed items
        if root is None:
            raise AdapterError("empty XML document")

    def _item(self, index: int, elem: Any) -> ParseResult:
        fields: dict[str, str] = {}
        request: bytes | None = None
        response: bytes | None = None
        bad_encoding = False
        for child in elem:
            if child.tag in _FIELDS:
                fields[child.tag] = (child.text or "").strip()[:16_384]
            elif child.tag == "request":
                request = _decode(child)
                bad_encoding |= request is None
            elif child.tag == "response":
                response = _decode(child)
                bad_encoding |= response is None and bool((child.text or "").strip())
        if bad_encoding and request is None:
            return RejectedRow(index, "request is not valid base64")
        url = fields.get("url", "")
        if "://" not in url or len(url) > 16_384:
            return RejectedRow(index, "missing, relative or oversized url")
        req_line, req_headers, req_body = _split_message(request or b"")
        method = valid_method(fields.get("method") or req_line.split(b" ", 1)[0].decode("latin-1"))
        if method is None:
            return RejectedRow(index, "missing or invalid request method")
        sha, size = canonical_sha256(
            {
                **fields,
                "request_sha256": hashlib.sha256(request or b"").hexdigest(),
                "response_sha256": hashlib.sha256(response or b"").hexdigest(),
            }
        )
        obs = HttpObservation(
            index=index,
            source_key=f"burp:{index}:{sha[:16]}",
            original_sha256=sha,
            original_size=size,
            method=method,
            url=url,
            observed_at=_time(fields.get("time")),
            request_headers=req_headers,
        )
        if bad_encoding:
            obs.warnings.append("response is not valid base64; response details skipped")
        obs.request_media_type = _header(req_headers, "content-type")
        if req_body:
            try:
                text = req_body.decode("utf-8")
            except UnicodeDecodeError:
                obs.warnings.append("binary request body hashed, not parsed")
            else:
                obs.request_body = text
                if len(text) > MAX_BODY_CHARS:
                    obs.warnings.append("request body exceeds parse limit; stored truncated")
        if response is not None and response:
            status_line, resp_headers, resp_body = _split_message(response)
            obs.response_headers = resp_headers
            m = _STATUS_LINE.match(status_line)
            obs.response_status = int(m.group(1)) if m else None
            obs.response_media_type = _header(resp_headers, "content-type")
            obs.response_body_size = len(resp_body)
            obs.response_body_sha256 = hashlib.sha256(resp_body).hexdigest()
            location = _header(resp_headers, "location")
            if location:
                obs.redirect_url = location[:4096]
        if obs.response_status is None and fields.get("status", "").isdigit():
            status = int(fields["status"])
            obs.response_status = status if 0 <= status <= 999 else None
        try:
            split = urlsplit(url)
            query_pairs = parse_qsl(split.query, keep_blank_values=True)
            path = split.path
        except ValueError:
            query_pairs, path = [], ""
        obs.graphql = detect_graphql(path, query_pairs, obs.request_body, obs.request_media_type)
        return obs
