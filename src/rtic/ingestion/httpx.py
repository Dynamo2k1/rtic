"""ProjectDiscovery httpx adapter (``httpx -json``). It has nothing to do with the Python library
of the same name; RTIC has no HTTP client.

Raw requests, responses, headers, bodies, screenshots and local paths are never read. Field names
of versions before 1.2.5 (``status-code``) are understood.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from typing import Any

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
    text_list,
    valid_method,
    whole_number,
)

INFO = AdapterInfo(
    name="httpx",
    version="1",
    formats=("httpx JSON Lines (-json)",),
    supported_versions="field names of ProjectDiscovery httpx 1.1 to 1.13, from its source code",
    provenance_fields=("url", "timestamp"),
    redaction="raw traffic, headers, bodies, extracted text, screenshots and local paths are never "
    "read; URLs, titles and server names are redacted per policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} rows",
    limitations=(
        "probes without an answer are counted, not imported",
        "titles and technologies are what the tool concluded; they are kept as evidence only",
    ),
)


class HttpxAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | HttpObservation]:
        self.notes = []
        rows = list(json_rows(data))
        if not rows:
            raise AdapterError(NO_ROWS)
        if len(rows) > self.max_entries:
            raise AdapterError(f"file has more than {self.max_entries} rows")
        if not any(isinstance(r, dict) and ("url" in r or r.get("failed") is True) for r in rows):
            raise AdapterError(WRONG_FILE)
        silent = 0
        followed = 0
        for index, row in enumerate(rows):
            if isinstance(row, dict) and row.get("failed") is True:
                silent += 1
                continue
            first = self._result(index, row)
            last = self._followed(first, row) if isinstance(first, HttpObservation) else None
            yield first
            if last:
                # An entry number that no row uses.
                last = replace(last, index=len(rows) + followed)
                followed += 1
                yield last
        if followed:
            self.notes.append(
                f"{followed} probe(s) followed a redirect; the answer is recorded, and its scope"
                " checked, at the place where it ended"
            )
        if silent:
            self.notes.append(f"{silent} probe(s) got no answer; they are not imported")

    @staticmethod
    def _followed(
        first: HttpObservation, row: dict[str, Any]
    ) -> HttpObservation | RejectedRow | None:
        """httpx reports a followed redirect under the first URL, but the status, title and type
        belong to the final one. Moves them to an observation of their own."""
        final = first_text(row, "final_url", "final-url")
        if not final or final == first.url:
            return None
        chain = row.get("chain_status_codes", row.get("chain-status-codes"))
        last = replace(
            first,
            source_key=f"{first.source_key}:final",
            method="GET",
            url=final,
            redirect_url=None,
            warnings=[],
            # Whose addresses these are is not stated.
            tool_report={
                k: v
                for k, v in first.tool_report.items()
                if k in ("title", "server", "technologies")
            },
        )
        first.response_status = whole_number(
            chain[0] if isinstance(chain, list) and chain else None, 100, 999
        )
        first.response_media_type = first.response_body_size = None
        first.redirect_url = first.redirect_url or final
        first.tool_report = {}
        if "://" not in final or len(final) > 16_384:
            return RejectedRow(first.index, "the final URL is relative or oversized")
        first.redirect_url = final
        return last

    @staticmethod
    def _result(index: int, row: Any) -> RejectedRow | HttpObservation:
        if not isinstance(row, dict):
            return RejectedRow(index, "not a JSON object")
        url = first_text(row, "url")
        if "://" not in url or len(url) > 16_384:
            return RejectedRow(index, "missing, relative or oversized url")
        sha, size = canonical_sha256(row)
        report = {
            "title": first_text(row, "title"),
            "server": first_text(row, "webserver"),
            "technologies": text_list(row.get("tech", row.get("technologies"))),
            "addresses": text_list(row.get("a")) + text_list(row.get("aaaa")),
            "canonical_names": text_list(row.get("cname", row.get("cnames"))),
            "cdn": first_text(row, "cdn_name", "cdn-name"),
        }
        obs = HttpObservation(
            index=index,
            source_key=f"httpx:{index}:{sha[:16]}",
            original_sha256=sha,
            original_size=size,
            method=valid_method(row.get("method")) or "GET",
            url=url,
            observed_at=first_text(row, "timestamp")[:64] or None,
            response_status=whole_number(row.get("status_code", row.get("status-code")), 100, 999),
            response_media_type=first_text(row, "content_type", "content-type")[:200] or None,
            response_body_size=whole_number(
                row.get("content_length", row.get("content-length")), 0, 2**53
            ),
            redirect_url=absolute_redirect(url, first_text(row, "location")),
            evidence_kind="inventory_row",
            tool_report={k: v for k, v in report.items() if v},
        )
        if valid_method(row.get("method")) is None:
            obs.warnings.append("the request method is not stated; recorded as GET")
        return obs
