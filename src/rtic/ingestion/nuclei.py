"""Nuclei JSON adapter (``nuclei -jsonl``, ``-jsonl-export`` and ``-json-export``).

Each match becomes a ``ScannerResult``. A row with ``matcher-status: false`` says that a template
did not match; it is counted and never imported. Raw traffic, the curl command, the encoded
template, local paths and out-of-band interactions are not read into RTIC. Field names of old
versions (before 2.5.3: ``templateID``, ``matched``, ``matcher_name``) are understood.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from rtic.domain import cvss
from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    AdapterError,
    AdapterInfo,
    RejectedRow,
    ScannerResult,
    canonical_sha256,
)

INFO = AdapterInfo(
    name="nuclei",
    version="1",
    formats=("nuclei JSON Lines (-jsonl)", "nuclei JSON array (-json-export)"),
    supported_versions="field names of nuclei 2.3 to 3.11, taken from its source code",
    provenance_fields=("template-id", "matcher-name", "matched-at", "timestamp"),
    redaction="requests, responses, curl commands, encoded templates, local paths and out-of-band "
    "interactions are not stored; extracted values are counted and fingerprinted, never kept",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} rows",
    limitations=(
        "a result is what the scanner reported; it is not a finding until a person tested it",
        "rows for templates that did not match are counted, not imported",
        "a result missing from a later file is not treated as fixed; the scan may be partial",
        "results of type 'file' have no network target and are rejected",
    ),
)

_SEVERITY = {
    "info": "informational",
    **{s: s for s in ("low", "medium", "high", "critical")},
}
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_CWE = re.compile(r"CWE-([1-9]\d{0,5})")


def _first(row: dict[str, Any], *keys: str) -> str:
    for k in keys:
        v = row.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _list(value: Any) -> list[str]:
    """Nuclei writes a list, null or (in old versions) one comma-separated string."""
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list):
        return []
    return [v.strip()[:500] for v in value[:50] if isinstance(v, str) and v.strip()]


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class NucleiAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | ScannerResult]:
        self.notes = []
        not_matched = 0
        seen = False
        for index, row in enumerate(self._rows(data)):
            seen = True
            if index >= self.max_entries:
                raise AdapterError(f"file has more than {self.max_entries} rows")
            if not isinstance(row, dict):
                yield RejectedRow(index, "not a JSON object")
            elif row.get("matcher-status") is False:
                not_matched += 1
            else:
                yield self._result(index, row)
        if not seen:
            raise AdapterError(
                "file has no results: the scan found nothing or did not finish (nothing imported)"
            )
        if not_matched:
            self.notes.append(f"{not_matched} row(s) skipped: the template did not match")

    @staticmethod
    def _rows(data: bytes) -> Iterator[Any]:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise AdapterError("file is not UTF-8 text") from exc
        if text.lstrip().startswith("["):
            try:
                rows = json.loads(text)
            except (json.JSONDecodeError, RecursionError):
                rows = None
            if isinstance(rows, list):
                yield from rows
                return
        for line in text.split("\n"):
            if line.strip():
                try:
                    yield json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    yield None

    @staticmethod
    def _result(index: int, row: dict[str, Any]) -> RejectedRow | ScannerResult:
        rule = _first(row, "template-id", "templateID")
        if not rule:
            return RejectedRow(index, "no template ID")
        kind = _first(row, "type")[:40]
        if kind == "file":
            return RejectedRow(index, "a 'file' result has no network target")
        target = _first(row, "matched-at", "matched", "url", "host")
        if not target:
            return RejectedRow(index, "no matched-at or host")
        info = _obj(row.get("info"))
        cls = _obj(info.get("classification"))
        warnings: list[str] = []
        reported_vector = _first(cls, "cvss-metrics")
        vector = None
        if reported_vector:
            try:
                vector = cvss.parse(reported_vector).vector
            except ValueError:
                warnings.append("CVSS vector not usable (kept as text in the evidence)")
        cwes = [f"CWE-{m[1]}" for x in _list(cls.get("cwe-id")) if (m := _CWE.fullmatch(x.upper()))]
        cves = [x.upper() for x in _list(cls.get("cve-id")) if _CVE.fullmatch(x.upper())]
        extracted = row.get("extracted-results", row.get("extracted_results"))
        extracted = extracted if isinstance(extracted, list) else []
        sha, size = canonical_sha256(row)
        matcher = _first(row, "matcher-name", "matcher_name") or _first(
            row, "extractor-name", "extractor_name"
        )
        return ScannerResult(
            index=index,
            source_key=f"nuclei:{rule[:200]}",
            original_sha256=sha,
            original_size=size,
            tool="nuclei",
            recipe="nuclei/1",
            rule_id=rule[:300],
            title=(_first(info, "name") or rule)[:300],
            target=target[:4096],
            matcher=matcher[:300],
            severity=_SEVERITY.get(_first(info, "severity").lower()),
            cvss_vector=vector,
            cwe_id=cwes[0] if cwes else None,
            cve_ids=tuple(cves),
            description=_first(info, "description")[:4000],
            remediation=_first(info, "remediation")[:4000],
            fuzzed_parameter=_first(row, "fuzzing_parameter")[:200],
            withheld=tuple(str(x)[:4096] for x in extracted[:200]),
            detail={
                "type": kind,
                "impact": _first(info, "impact")[:4000],
                "references": _list(info.get("reference")),
                "tags": _list(info.get("tags")),
                "weaknesses": cwes,
                "reported_cvss": reported_vector[:300],
                "ip": _first(row, "ip")[:64],
            },
            observed_at=_first(row, "timestamp")[:64] or None,
            warnings=warnings,
        )
