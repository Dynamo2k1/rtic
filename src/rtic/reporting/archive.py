"""Engagement archive v1: a self-contained, redacted, verifiable export (spec §13).

Layout of the ``.rticx`` file (a ZIP container, stored without compression ratio tricks):

    manifest.json            format, versions, engagement, per-table row counts and SHA-256
    data/<table>.jsonl       one JSON object per row, deterministic order

Only redacted data exists in RTIC, so only redacted data is exported. The search index is not
exported and is rebuilt on restore. Restore validates names, sizes, hashes, schema version and
collisions before writing anything, and writes in one transaction.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FORMAT = "rtic-engagement-archive"
FORMAT_VERSION = 5
# Tables added by each format version. Older archives are accepted: their missing tables are empty.
# Restoring an older archive into a newer schema relies on migrations being additive (new tables
# and nullable columns only); a non-additive migration must bump FORMAT_VERSION and convert.
ADDED_IN = {
    2: frozenset({"subject_version", "change_record", "review_task"}),
    3: frozenset({"entity"}),
    4: frozenset({"scanner_result", "scanner_sighting"}),
    5: frozenset({"risk_acceptance"}),
}
MAX_ENTRY_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_RATIO = 200  # uncompressed / compressed, against decompression bombs


@dataclass(frozen=True)
class TableSpec:
    name: str
    select: str  # SQL selecting this engagement's rows; one '?' = engagement id
    order: str  # deterministic ORDER BY
    actor_columns: tuple[str, ...] = ()


# Dependency order for restore. Workspace-level rows that the engagement references come first.
TABLES: tuple[TableSpec, ...] = (
    TableSpec("actor", "SELECT * FROM actor WHERE id IN ({actor_ids})", "id"),
    TableSpec(
        "program",
        "SELECT p.* FROM program p JOIN engagement e ON e.program_id = p.id WHERE e.id = ?",
        "id",
        ("created_by",),
    ),
    TableSpec(
        "control_pack",
        "SELECT * FROM control_pack WHERE id IN (SELECT DISTINCT"
        " t.pack_row_id FROM control_template t JOIN assessment_obligation o"
        " ON o.template_id = t.id WHERE o.engagement_id = ?)",
        "id",
        ("installed_by",),
    ),
    TableSpec(
        "control_template",
        "SELECT * FROM control_template WHERE pack_row_id IN"
        " (SELECT DISTINCT t.pack_row_id FROM control_template t JOIN"
        " assessment_obligation o ON o.template_id = t.id WHERE o.engagement_id = ?)",
        "id",
    ),
    TableSpec("engagement", "SELECT * FROM engagement WHERE id = ?", "id", ("created_by",)),
    TableSpec(
        "engagement_approver",
        "SELECT * FROM engagement_approver WHERE engagement_id = ?",
        "actor_id",
        ("actor_id", "added_by"),
    ),
    TableSpec(
        "scope_version",
        "SELECT * FROM scope_version WHERE engagement_id = ?",
        "version_no",
        ("created_by", "approved_by"),
    ),
    TableSpec(
        "scope_rule",
        "SELECT * FROM scope_rule WHERE engagement_id = ?",
        "scope_version_id, position, id",
        ("created_by",),
    ),
    TableSpec(
        "import_batch", "SELECT * FROM import_batch WHERE engagement_id = ?", "id", ("created_by",)
    ),
    TableSpec("source_record", "SELECT * FROM source_record WHERE engagement_id = ?", "id"),
    TableSpec("evidence_artifact", "SELECT * FROM evidence_artifact WHERE engagement_id = ?", "id"),
    TableSpec("asset", "SELECT * FROM asset WHERE engagement_id = ?", "id"),
    TableSpec("interface", "SELECT * FROM interface WHERE engagement_id = ?", "id"),
    TableSpec("entity", "SELECT * FROM entity WHERE engagement_id = ?", "id"),
    TableSpec("operation", "SELECT * FROM operation WHERE engagement_id = ?", "id"),
    TableSpec(
        "operation_alias",
        "SELECT * FROM operation_alias WHERE engagement_id = ?",
        "operation_id, raw_path",
    ),
    TableSpec(
        "scanner_result",
        "SELECT * FROM scanner_result WHERE engagement_id = ?",
        "id",
        ("decided_by",),
    ),
    TableSpec(
        "scanner_sighting",
        "SELECT * FROM scanner_sighting WHERE engagement_id = ?",
        "source_record_id",
    ),
    TableSpec("parameter", "SELECT * FROM parameter WHERE engagement_id = ?", "id"),
    TableSpec(
        "record_subject",
        "SELECT * FROM record_subject WHERE engagement_id = ?",
        "source_record_id, subject_type, subject_id",
    ),
    TableSpec("relationship", "SELECT * FROM relationship WHERE engagement_id = ?", "id"),
    TableSpec(
        "subject_version",
        "SELECT * FROM subject_version WHERE engagement_id = ?",
        "subject_id, version_no",
    ),
    TableSpec(
        "assessment_context",
        "SELECT * FROM assessment_context WHERE engagement_id = ?",
        "id",
        ("created_by",),
    ),
    TableSpec(
        "assessment_obligation",
        "SELECT * FROM assessment_obligation WHERE engagement_id = ?",
        "id",
        ("created_by",),
    ),
    TableSpec(
        "attempt",
        "SELECT * FROM attempt WHERE engagement_id = ?",
        "created_at, id",
        ("created_by",),
    ),
    TableSpec(
        "attempt_evidence",
        "SELECT * FROM attempt_evidence WHERE engagement_id = ?",
        "attempt_id, evidence_id",
    ),
    TableSpec(
        "obligation_event",
        "SELECT * FROM obligation_event WHERE engagement_id = ?",
        "seq",
        ("actor_id",),
    ),
    TableSpec(
        "finding",
        "SELECT * FROM finding WHERE engagement_id = ?",
        "id",
        ("created_by", "reviewed_by"),
    ),
    TableSpec(
        "finding_link",
        "SELECT * FROM finding_link WHERE engagement_id = ?",
        "finding_id, link_type, target_id",
        ("created_by",),
    ),
    TableSpec(
        "risk_acceptance",
        "SELECT * FROM risk_acceptance WHERE engagement_id = ?",
        "rowid",
        ("created_by", "ended_by"),
    ),
    TableSpec(
        "change_record",
        "SELECT * FROM change_record WHERE engagement_id = ?",
        "id",
        ("detected_by", "decided_by"),
    ),
    TableSpec(
        "proposal",
        "SELECT * FROM proposal WHERE engagement_id = ?",
        "id",
        ("created_by", "decided_by"),
    ),
    TableSpec(
        "review_task",
        "SELECT * FROM review_task WHERE engagement_id = ?",
        "id",
        ("claimed_by", "created_by", "closed_by"),
    ),
    TableSpec(
        "audit_event", "SELECT * FROM audit_event WHERE engagement_id = ?", "seq", ("actor_id",)
    ),
)
TABLE_NAMES = frozenset(t.name for t in TABLES)


def tables_for_format(version: int) -> frozenset[str]:
    names = set(TABLE_NAMES)
    for v, added in ADDED_IN.items():
        if version < v:
            names -= added
    return frozenset(names)


# Columns that are local surrogate keys and must not be carried across databases.
DROP_COLUMNS = {"obligation_event": ("seq",), "audit_event": ("seq",)}


def _jsonl(rows: Iterable[dict[str, Any]]) -> bytes:
    return b"".join(
        json.dumps(r, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        for r in rows
    )


def collect(conn: sqlite3.Connection, engagement_id: str) -> dict[str, list[dict[str, Any]]]:
    data: dict[str, list[dict[str, Any]]] = {}
    for spec in TABLES[1:]:
        rows = conn.execute(
            f"{spec.select} ORDER BY {spec.order}",  # constant table specs only
            (engagement_id,),
        ).fetchall()
        drop = DROP_COLUMNS.get(spec.name, ())
        data[spec.name] = [
            {k: r[k] for k in r.keys() if k not in drop}  # noqa: SIM118 - sqlite3.Row
            for r in rows
        ]
    actor_ids: set[str] = set()
    for spec in TABLES:
        for row in data.get(spec.name, []):
            actor_ids.update(row[c] for c in spec.actor_columns if row.get(c))
    placeholders = ",".join("?" * len(actor_ids)) or "NULL"
    data["actor"] = [
        dict(r)
        for r in conn.execute(
            f"SELECT * FROM actor WHERE id IN ({placeholders}) ORDER BY id",  # noqa: S608
            sorted(actor_ids),
        )
    ]
    return data


def write_archive(
    path: Path, data: dict[str, list[dict[str, Any]]], manifest_extra: dict[str, Any]
) -> dict[str, Any]:
    tables: dict[str, Any] = {}
    blobs: dict[str, bytes] = {}
    for spec in TABLES:
        blob = _jsonl(data[spec.name])
        blobs[spec.name] = blob
        tables[spec.name] = {
            "rows": len(data[spec.name]),
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        **manifest_extra,
        "tables": tables,
        "evidence": "redacted derived content only; no raw evidence",
        "search_index": "not included; rebuilt on restore",
    }
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh, zipfile.ZipFile(fh, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest, indent=1, sort_keys=True))
            for name, blob in blobs.items():
                zf.writestr(f"data/{name}.jsonl", blob)
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    return manifest


class ArchiveError(ValueError):
    pass


def read_archive(path: Path) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    """Validate and load an archive. Raises ``ArchiveError`` on any inconsistency."""
    if not path.is_file():
        raise ArchiveError("archive not found or not a regular file")
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise ArchiveError("not a valid archive (bad zip)") from exc
    with zf:
        allowed = {"manifest.json"} | {f"data/{n}.jsonl" for n in TABLE_NAMES}
        total = 0
        for info in zf.infolist():
            if info.filename not in allowed or info.is_dir():
                raise ArchiveError(f"unexpected archive entry {info.filename[:100]!r}")
            if info.flag_bits & 0x1:
                raise ArchiveError("encrypted archive entries are not supported")
            if info.file_size > MAX_ENTRY_BYTES:
                raise ArchiveError(f"archive entry too large: {info.filename}")
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                raise ArchiveError(f"suspicious compression ratio: {info.filename}")
            total += info.file_size
        if total > MAX_TOTAL_BYTES:
            raise ArchiveError("archive too large")
        try:
            manifest = json.loads(zf.read("manifest.json"))
        except (KeyError, json.JSONDecodeError) as exc:
            raise ArchiveError("missing or invalid manifest.json") from exc
        version = manifest.get("format_version")
        if (
            manifest.get("format") != FORMAT
            or not isinstance(version, int)
            or isinstance(version, bool)
            or not 1 <= version <= FORMAT_VERSION
        ):
            raise ArchiveError("unsupported archive format or version")
        expected = tables_for_format(version)
        tables = manifest.get("tables")
        if not isinstance(tables, dict) or set(tables) != expected:
            raise ArchiveError("manifest table list does not match this rtic version")
        data: dict[str, list[dict[str, Any]]] = {n: [] for n in TABLE_NAMES - expected}
        for name in sorted(expected):
            blob = zf.read(f"data/{name}.jsonl")
            if hashlib.sha256(blob).hexdigest() != tables[name].get("sha256"):
                raise ArchiveError(f"hash mismatch for {name}")
            rows = [json.loads(line) for line in io.BytesIO(blob).read().splitlines() if line]
            if len(rows) != tables[name].get("rows"):
                raise ArchiveError(f"row count mismatch for {name}")
            if not all(isinstance(r, dict) for r in rows):
                raise ArchiveError(f"malformed rows in {name}")
            data[name] = rows
    return manifest, data
