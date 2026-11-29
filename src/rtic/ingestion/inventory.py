"""Generic JSON / CSV web inventory adapter.

Documented format (``docs/integrations/inventory-format.md``):

- JSON: a list of objects, or ``{"items": [...]}``.
- CSV: UTF-8 with a header row.

Each row has a required ``url`` (absolute) and optional ``method`` (default GET), ``observed_at``
and ``source_id`` (a stable upstream identifier). Unknown columns are ignored, never executed or
interpreted.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from typing import Any

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    AdapterError,
    AdapterInfo,
    HttpObservation,
    ParseResult,
    RejectedRow,
    canonical_sha256,
    valid_method,
)

INFO = AdapterInfo(
    name="inventory",
    version="1",
    formats=("JSON list of objects", "CSV with header row"),
    supported_versions="rtic inventory format v1",
    provenance_fields=("source_id", "observed_at"),
    redaction="URL query values and secret-shaped text per redaction policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} rows",
    limitations=("only url/method/observed_at/source_id are used; other columns are ignored",),
)


class InventoryAdapter:
    info = INFO

    def __init__(self, fmt: str, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        if fmt not in ("json", "csv"):
            raise AdapterError("inventory format must be 'json' or 'csv'")
        self.fmt = fmt
        self.max_entries = max_entries

    def parse(self, data: bytes) -> Iterator[ParseResult]:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise AdapterError("inventory file is not valid UTF-8") from exc
        rows = self._json_rows(text) if self.fmt == "json" else self._csv_rows(text)
        for index, row in enumerate(rows):
            if index >= self.max_entries:
                raise AdapterError(f"inventory exceeds {self.max_entries} rows")
            yield self._row(index, row)

    def _json_rows(self, text: str) -> list[Any]:
        try:
            doc = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise AdapterError(f"inventory is not valid JSON ({type(exc).__name__})") from exc
        if isinstance(doc, dict) and isinstance(doc.get("items"), list):
            doc = doc["items"]
        if not isinstance(doc, list):
            raise AdapterError('inventory JSON must be a list or {"items": [...]}')
        return doc

    def _csv_rows(self, text: str) -> Iterator[dict[str, str]]:
        csv.field_size_limit(64 * 1024)
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not reader.fieldnames or "url" not in [f.strip().lower() for f in reader.fieldnames]:
            raise AdapterError("inventory CSV needs a header row with a 'url' column")
        try:
            for row in reader:
                yield {(k or "").strip().lower(): (v or "") for k, v in row.items() if k}
        except csv.Error as exc:
            raise AdapterError(f"malformed CSV: {exc}") from exc

    def _row(self, index: int, row: Any) -> ParseResult:
        if not isinstance(row, dict):
            return RejectedRow(index, "row is not an object")
        url = row.get("url")
        if not isinstance(url, str) or "://" not in url or len(url) > 16_384:
            return RejectedRow(index, "missing, relative or oversized url")
        method = valid_method(row.get("method") or "GET")
        if method is None:
            return RejectedRow(index, "invalid method")
        sha, size = canonical_sha256(row)
        sid = row.get("source_id")
        key = (
            f"inventory:{str(sid)[:200]}"
            if isinstance(sid, (str, int)) and str(sid)
            else (f"inventory:{index}:{sha[:16]}")
        )
        obs = HttpObservation(
            index=index,
            source_key=key,
            original_sha256=sha,
            original_size=size,
            method=method,
            url=url,
            evidence_kind="inventory_row",
        )
        observed = row.get("observed_at")
        if isinstance(observed, str) and len(observed) <= 64:
            obs.observed_at = observed
        return obs
