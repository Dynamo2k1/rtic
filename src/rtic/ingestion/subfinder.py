"""subfinder adapter (``subfinder -oJ``): host names found in public sources.

A name says nothing about whether the host exists, answers or belongs to the client. Scope decides
on each name like on every other import.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    NO_ROWS,
    WRONG_FILE,
    AdapterError,
    AdapterInfo,
    HostObservation,
    RejectedRow,
    canonical_sha256,
    first_text,
    json_rows,
    text_list,
)

INFO = AdapterInfo(
    name="subfinder",
    version="1",
    formats=("subfinder JSON Lines (-oJ, also with -oI or -cs)",),
    supported_versions="field names of subfinder 2.5 to 2.17, taken from its source code",
    provenance_fields=("host", "source"),
    redaction="only the name, address and source are read",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} rows",
    limitations=(
        "a listed name may not exist, answer or belong to the client",
        "subfinder does not write when it found a name; only the import time is known",
    ),
)


class SubfinderAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | HostObservation]:
        rows = list(json_rows(data))
        if not rows:
            raise AdapterError(NO_ROWS)
        if len(rows) > self.max_entries:
            raise AdapterError(f"file has more than {self.max_entries} rows")
        if not any(isinstance(r, dict) and "host" in r for r in rows):
            raise AdapterError(WRONG_FILE)
        self.notes = ["subfinder states no time; only the time of this import is known"]
        for index, row in enumerate(rows):
            yield self._result(index, row)

    @staticmethod
    def _result(index: int, row: Any) -> RejectedRow | HostObservation:
        if not isinstance(row, dict):
            return RejectedRow(index, "not a JSON object")
        host = first_text(row, "host")
        if not host or len(host) > 253 or any(c.isspace() or c in "/@?#" for c in host):
            return RejectedRow(index, "no usable host name")
        sha, size = canonical_sha256(row)
        return HostObservation(
            index=index,
            source_key=f"subfinder:{index}:{sha[:16]}",
            original_sha256=sha,
            original_size=size,
            host=host,
            tool="subfinder",
            addresses=tuple(text_list(row.get("ip"))),
            sources=tuple(text_list(row.get("sources", row.get("source")))),
        )
