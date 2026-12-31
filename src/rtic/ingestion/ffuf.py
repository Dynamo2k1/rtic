"""ffuf JSON adapter (``ffuf -of json``, ``-of ejson`` and the lines of ``-json``).

ffuf writes its command line, request headers and POST data into the file, and these often hold a
session. They are never read. Payloads are not read either: one that is part of the URL is kept
as part of the URL, under the same redaction as every imported URL.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    NO_ROWS,
    WRONG_FILE,
    AdapterError,
    AdapterInfo,
    HttpObservation,
    RejectedRow,
    absolute_redirect,
    canonical_sha256,
    first_text,
    json_rows,
    valid_method,
    whole_number,
)

INFO = AdapterInfo(
    name="ffuf",
    version="1",
    formats=("ffuf JSON (-of json, -of ejson)", "ffuf JSON Lines (-json)"),
    supported_versions="field names of ffuf 1.0 to 2.3, taken from its source code",
    provenance_fields=("url", "status", "time (when the file was saved)"),
    redaction="the command line, headers, POST data, proxy, payloads, scraper results and local "
    "paths are never read; URLs are redacted per policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} results",
    limitations=(
        "a hit says that a filter matched an answer; it is not a finding",
        "ffuf stores only what matched, so paths that are missing were not necessarily tested",
        "a result whose Host header names another host than its URL is rejected",
    ),
)


def _host_only(host: str) -> str:
    try:
        return (urlsplit(f"//{host}").hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


class FfufAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | HttpObservation]:
        self.notes = []
        rows, config, saved_at = self._read(data)
        if not rows:
            raise AdapterError(NO_ROWS)
        if len(rows) > self.max_entries:
            raise AdapterError(f"file has more than {self.max_entries} results")
        if not any(isinstance(r, dict) and "url" in r for r in rows):
            raise AdapterError(WRONG_FILE)
        method = valid_method(config.get("method"))
        if method is None:
            self.notes.append("the request method is not stated in this file; recorded as GET")
        template = first_text(config, "url")
        keywords = {
            k
            for r in rows[:1]
            if isinstance(r, dict) and isinstance(r.get("input"), dict)
            for k in r["input"]
            if k != "FFUFHASH"
        }
        if template and keywords and not any(k in template for k in keywords):
            self.notes.append(
                "ffuf fuzzed something other than the URL (a header or the body); the payloads"
                " are not stored"
            )
        for index, row in enumerate(rows):
            yield self._result(index, row, method or "GET", saved_at)

    @staticmethod
    def _read(data: bytes) -> tuple[list[Any], dict[str, Any], str | None]:
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("results"), list):
            config = doc.get("config")
            saved = first_text(doc, "time")[:64] or None
            return doc["results"], config if isinstance(config, dict) else {}, saved
        return list(json_rows(data)), {}, None

    @staticmethod
    def _result(
        index: int, row: Any, method: str, saved_at: str | None
    ) -> RejectedRow | HttpObservation:
        if not isinstance(row, dict):
            return RejectedRow(index, "not a JSON object")
        url = first_text(row, "url")
        if "://" not in url or len(url) > 16_384:
            return RejectedRow(index, "missing, relative or oversized url")
        host = _host_only(first_text(row, "host"))
        try:
            url_host = (urlsplit(url).hostname or "").rstrip(".").lower()
        except ValueError:
            return RejectedRow(index, "url is not valid")
        if host and host != url_host:
            return RejectedRow(index, "the Host header names another host than the URL")
        sha, size = canonical_sha256(row)
        return HttpObservation(
            index=index,
            source_key=f"ffuf:{index}:{sha[:16]}",
            original_sha256=sha,
            original_size=size,
            method=method,
            url=url,
            observed_at=saved_at,
            response_status=whole_number(row.get("status"), 100, 999),
            response_media_type=first_text(row, "content-type")[:200] or None,
            response_body_size=whole_number(row.get("length"), 0, 2**53),
            redirect_url=absolute_redirect(url, first_text(row, "redirectlocation")),
            evidence_kind="inventory_row",
        )
