"""Export, restore, backup (spec §13). Human-only, audited, verified after every restore."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from rtic import __version__
from rtic.application.context import ServiceContext
from rtic.application.inventory import reindex_engagement
from rtic.domain.clock import now_text
from rtic.domain.enums import Permission
from rtic.errors import Conflict, ValidationFailed, WorkspaceError
from rtic.evidence.redaction import KEY_FILE
from rtic.reporting import archive
from rtic.storage import migrate as migrations
from rtic.storage.db import connect, read_snapshot
from rtic.storage.paths import WorkspacePaths, ensure_private_dir

# ------------------------------------------------------------------ export


def export_engagement(
    ctx: ServiceContext, engagement_id: str, path: Path, *, overwrite: bool = False
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EXPORT,
        action="archive.export",
        subject_type="engagement",
        subject_id=eng.id,
        engagement_id=eng.id,
    )
    if path.exists() and not overwrite:
        raise Conflict("output file exists; pass overwrite to replace it", path=path.name)
    if path.suffix != ".rticx":
        raise ValidationFailed("archive file name must end with .rticx")
    with read_snapshot(ctx.conn):  # one consistent view of every table
        data = archive.collect(ctx.conn, eng.id)
        schema = migrations.current_version(ctx.conn)
    manifest = archive.write_archive(
        path,
        data,
        {
            "rtic_version": __version__,
            "schema_version": schema,
            "created_at": now_text(),
            "created_by": ctx.actor.label,
            "engagement_id": eng.id,
            "engagement_name": eng.name,
            "source_workspace_id": ctx.workspace.id,
        },
    )
    with ctx.write():
        ctx.audit(
            action="archive.export",
            subject_type="engagement",
            subject_id=eng.id,
            engagement_id=eng.id,
            detail={
                "file": path.name,
                "tables": {k: v["rows"] for k, v in manifest["tables"].items()},
            },
        )
    return {
        "path": str(path),
        "sha256": _file_sha256(path),
        "tables": {k: v["rows"] for k, v in manifest["tables"].items()},
    }


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ restore


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info('{table}')")}


def _insert(conn: sqlite3.Connection, table: str, row: dict[str, Any], allowed: set[str]) -> None:
    unknown = set(row) - allowed
    if unknown:
        raise archive.ArchiveError(f"unknown column(s) for {table}: {sorted(unknown)[:5]}")
    cols = list(row)
    conn.execute(
        f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",  # noqa: S608
        [row[c] for c in cols],
    )


def restore_archive(ctx: ServiceContext, path: Path) -> dict[str, Any]:
    """Restore an archive into the current workspace (typically a fresh, isolated one)."""
    ctx.require(Permission.IMPORT, action="archive.restore", subject_type="engagement")
    ctx.require(Permission.EDIT, action="archive.restore", subject_type="engagement")
    try:
        manifest, data = archive.read_archive(path)
    except archive.ArchiveError as exc:
        raise ValidationFailed(f"archive rejected: {exc}") from exc
    conn = ctx.conn
    schema = migrations.current_version(conn)
    archived_schema = manifest.get("schema_version")
    if not isinstance(archived_schema, int) or isinstance(archived_schema, bool):
        raise ValidationFailed("archive manifest has no valid schema_version")
    if archived_schema > schema:
        raise ValidationFailed(
            f"archive schema {archived_schema} is newer than workspace schema {schema}; "
            "upgrade rtic and migrate the workspace first"
        )
    eng_rows = data["engagement"]
    if len(eng_rows) != 1 or eng_rows[0]["id"] != manifest.get("engagement_id"):
        raise ValidationFailed("archive must contain exactly the manifest's engagement")
    eid = eng_rows[0]["id"]
    if conn.execute("SELECT 1 FROM engagement WHERE id = ?", (eid,)).fetchone():
        raise Conflict(
            "engagement already exists in this workspace; restore into a fresh workspace",
            engagement_id=eid,
        )
    cols = {t.name: _columns(conn, t.name) for t in archive.TABLES}
    remapped: dict[str, int] = {}

    try:
        with ctx.write():
            actor_map = _restore_actors(ctx, data["actor"], cols["actor"], remapped)
            program_map = _restore_program(
                ctx, data["program"], actor_map, cols["program"], remapped
            )
            template_map = _restore_packs(ctx, data, actor_map, cols, remapped)
            specs = {t.name: t for t in archive.TABLES}

            def fix(table: str, row: dict[str, Any]) -> dict[str, Any]:
                out = dict(row)
                if "workspace_id" in out:
                    out["workspace_id"] = ctx.workspace.id
                for c in specs[table].actor_columns:
                    if out.get(c):
                        out[c] = actor_map.get(out[c], out[c])
                if table == "engagement":
                    out["program_id"] = program_map.get(out["program_id"], out["program_id"])
                if table == "assessment_obligation":
                    out["template_id"] = template_map.get(out["template_id"], out["template_id"])
                return out

            for row in data["engagement"]:
                _insert(conn, "engagement", fix("engagement", row), cols["engagement"])
            for row in data["engagement_approver"]:
                _insert(
                    conn,
                    "engagement_approver",
                    fix("engagement_approver", row),
                    cols["engagement_approver"],
                )
            _restore_scope(conn, data, fix, cols)
            for table in (
                "import_batch",
                "source_record",
                "evidence_artifact",
                "asset",
                "interface",
                "entity",
                "operation",
                "operation_alias",
                "parameter",
                "record_subject",
                "relationship",
                "subject_version",
                "assessment_context",
                "assessment_obligation",
                "attempt",
                "attempt_evidence",
                "obligation_event",
                "finding",
                "finding_link",
                "change_record",
                "proposal",
                "review_task",
                "audit_event",
            ):
                for row in data[table]:
                    _insert(conn, table, fix(table, row), cols[table])
            fk = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk:
                raise archive.ArchiveError(f"foreign key violations after restore: {len(fk)}")
            indexed = reindex_engagement(conn, eid)
            ctx.audit(
                action="archive.restore",
                subject_type="engagement",
                subject_id=eid,
                engagement_id=eid,
                detail={
                    "file": path.name,
                    "source_workspace": manifest.get("source_workspace_id"),
                    "remapped": remapped,
                },
            )
    except archive.ArchiveError as exc:
        raise ValidationFailed(f"archive rejected: {exc}") from exc
    except sqlite3.IntegrityError as exc:
        raise ValidationFailed(f"archive violates database invariants: {exc}") from exc
    report = verify_restore(conn, eid, manifest, added_audit_events=1)
    return {"engagement_id": eid, "remapped": remapped, "search_index": indexed, **report}


def _restore_actors(
    ctx: ServiceContext, rows: list[dict[str, Any]], cols: set[str], remapped: dict[str, int]
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for row in rows:
        same = ctx.conn.execute("SELECT id FROM actor WHERE id = ?", (row["id"],)).fetchone()
        if same:
            mapping[row["id"]] = row["id"]
            continue
        by_name = ctx.conn.execute(
            "SELECT id FROM actor WHERE kind = ? AND name = ?", (row["kind"], row["name"])
        ).fetchone()
        if by_name:
            mapping[row["id"]] = by_name["id"]
            remapped["actor"] = remapped.get("actor", 0) + 1
            continue
        _insert(ctx.conn, "actor", {**row, "workspace_id": ctx.workspace.id}, cols)
        mapping[row["id"]] = row["id"]
    return mapping


def _restore_program(
    ctx: ServiceContext,
    rows: list[dict[str, Any]],
    actor_map: dict[str, str],
    cols: set[str],
    remapped: dict[str, int],
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for row in rows:
        existing = ctx.conn.execute(
            "SELECT id, name FROM program WHERE id = ? OR name = ?", (row["id"], row["name"])
        ).fetchone()
        if existing:
            mapping[row["id"]] = existing["id"]
            if existing["id"] != row["id"]:
                remapped["program"] = remapped.get("program", 0) + 1
            continue
        _insert(
            ctx.conn,
            "program",
            {
                **row,
                "workspace_id": ctx.workspace.id,
                "created_by": actor_map.get(row["created_by"], row["created_by"]),
            },
            cols,
        )
        mapping[row["id"]] = row["id"]
    return mapping


def _restore_packs(
    ctx: ServiceContext,
    data: dict[str, list[dict[str, Any]]],
    actor_map: dict[str, str],
    cols: dict[str, set[str]],
    remapped: dict[str, int],
) -> dict[str, str]:
    template_map: dict[str, str] = {}
    for pack in data["control_pack"]:
        existing = ctx.conn.execute(
            "SELECT id, content_sha256 FROM control_pack WHERE pack_id = ? AND version = ?",
            (pack["pack_id"], pack["version"]),
        ).fetchone()
        templates = [t for t in data["control_template"] if t["pack_row_id"] == pack["id"]]
        if existing:
            if existing["content_sha256"] != pack["content_sha256"]:
                raise Conflict(
                    f"pack {pack['pack_id']}@{pack['version']} exists here with different content"
                )
            local = {
                r["control_id"]: r["id"]
                for r in ctx.conn.execute(
                    "SELECT id, control_id FROM control_template WHERE pack_row_id = ?",
                    (existing["id"],),
                )
            }
            for t in templates:
                template_map[t["id"]] = local[t["control_id"]]
            remapped["control_pack"] = remapped.get("control_pack", 0) + 1
            continue
        _insert(
            ctx.conn,
            "control_pack",
            {
                **pack,
                "workspace_id": ctx.workspace.id,
                "installed_by": actor_map.get(pack["installed_by"], pack["installed_by"]),
            },
            cols["control_pack"],
        )
        for t in templates:
            _insert(ctx.conn, "control_template", t, cols["control_template"])
            template_map[t["id"]] = t["id"]
    return template_map


def _restore_scope(
    conn: sqlite3.Connection,
    data: dict[str, list[dict[str, Any]]],
    fix: Any,
    cols: dict[str, set[str]],
) -> None:
    """Replay scope history in version order so immutability triggers stay meaningful."""
    rules_by_version: dict[str, list[dict[str, Any]]] = {}
    for r in data["scope_rule"]:
        rules_by_version.setdefault(r["scope_version_id"], []).append(r)
    for sv in sorted(data["scope_version"], key=lambda r: r["version_no"]):
        row = fix("scope_version", sv)
        final = {k: row[k] for k in ("status", "approved_at", "approved_by", "row_version")}
        draft = {**row, "status": "draft", "approved_at": None, "approved_by": None}
        _insert(conn, "scope_version", draft, cols["scope_version"])
        for rule in rules_by_version.get(sv["id"], []):
            _insert(conn, "scope_rule", fix("scope_rule", rule), cols["scope_rule"])
        if final["status"] != "draft" or final["row_version"] != draft["row_version"]:
            conn.execute(
                "UPDATE scope_version SET status = ?, approved_at = ?, approved_by = ?,"
                " row_version = ? WHERE id = ?",
                (
                    final["status"],
                    final["approved_at"],
                    final["approved_by"],
                    final["row_version"],
                    sv["id"],
                ),
            )


def verify_restore(
    conn: sqlite3.Connection, eid: str, manifest: dict[str, Any], *, added_audit_events: int = 0
) -> dict[str, Any]:
    """Compare counts with the manifest and recheck evidence hashes."""
    data = archive.collect(conn, eid)
    mismatches = {}
    for name, meta in manifest["tables"].items():
        if name in ("actor", "program", "control_pack", "control_template"):
            continue  # workspace-level rows may be shared or remapped
        expected = meta["rows"] + (added_audit_events if name == "audit_event" else 0)
        if len(data[name]) != expected:
            mismatches[name] = {"expected": expected, "found": len(data[name])}
    bad_hashes = [
        r["id"]
        for r in data["evidence_artifact"]
        if hashlib.sha256(r["content"].encode()).hexdigest() != r["derived_sha256"]
    ]
    integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
    return {
        "verified": not mismatches and not bad_hashes and integrity == "ok",
        "count_mismatches": mismatches,
        "evidence_hash_failures": bad_hashes,
        "evidence_checked": len(data["evidence_artifact"]),
        "integrity": integrity,
    }


# ------------------------------------------------------------------ backup


def backup_workspace(ctx: ServiceContext, out_dir: Path) -> dict[str, Any]:
    """Consistent online backup (SQLite backup API) plus the redaction key and a manifest."""
    ctx.require(Permission.EXPORT, action="workspace.backup", subject_type="workspace")
    if out_dir.exists():
        raise Conflict("backup directory already exists", path=out_dir.name)
    ensure_private_dir(out_dir)
    try:
        dest_db = out_dir / "rtic.db"
        dest = connect(dest_db)
        try:
            ctx.conn.backup(dest)
            integrity = dest.execute("PRAGMA integrity_check").fetchone()[0]
            schema = migrations.current_version(dest)
            counts = {
                t: dest.execute(f"SELECT count(*) FROM {t}").fetchone()[0]  # noqa: S608
                for t in (
                    "engagement",
                    "operation",
                    "evidence_artifact",
                    "assessment_obligation",
                    "audit_event",
                )
            }
            dest.execute("PRAGMA journal_mode = DELETE")  # single self-contained file
        finally:
            dest.close()
        if integrity != "ok":
            raise WorkspaceError(f"backup failed integrity check: {integrity}")
        key_src = ctx.paths.root / KEY_FILE
        files = {"rtic.db": dest_db}
        if key_src.exists():
            shutil.copy2(key_src, out_dir / KEY_FILE)
            os.chmod(out_dir / KEY_FILE, 0o600)
            files[KEY_FILE] = out_dir / KEY_FILE
        manifest = {
            "format": "rtic-workspace-backup",
            "format_version": 1,
            "rtic_version": __version__,
            "schema_version": schema,
            "created_at": now_text(),
            "workspace_id": ctx.workspace.id,
            "counts": counts,
            "files": {name: _file_sha256(p) for name, p in files.items()},
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True))
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise
    with ctx.write():
        ctx.audit(
            action="workspace.backup",
            subject_type="workspace",
            subject_id=None,
            engagement_id=None,
            detail={"dir": out_dir.name, "counts": counts},
        )
    return {"path": str(out_dir), **manifest}


def restore_backup(backup_dir: Path, target: WorkspacePaths) -> dict[str, Any]:
    """Restore a backup into a NEW workspace directory, verifying hashes and integrity."""
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValidationFailed("not a backup directory (manifest.json missing)")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("format") != "rtic-workspace-backup" or manifest.get("format_version") != 1:
        raise ValidationFailed("unsupported backup format")
    files = manifest.get("files", {})
    if set(files) - {"rtic.db", KEY_FILE} or "rtic.db" not in files:
        raise ValidationFailed("unexpected files in backup manifest")
    for name, digest in files.items():
        if _file_sha256(backup_dir / name) != digest:
            raise ValidationFailed(f"hash mismatch for {name}; backup is damaged")
    if target.db.exists():
        raise Conflict(
            "target workspace already exists; choose a new workspace name", workspace=target.name
        )
    ensure_private_dir(target.root)
    ensure_private_dir(target.evidence)
    try:
        src = connect(backup_dir / "rtic.db", read_only=True)
        dst = connect(target.db)
        try:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode = WAL")
            integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
            pending = migrations.verify(dst)
            counts = {
                t: dst.execute(f"SELECT count(*) FROM {t}").fetchone()[0]  # noqa: S608
                for t in manifest["counts"]
            }
        finally:
            src.close()
            dst.close()
        if KEY_FILE in files:
            shutil.copy2(backup_dir / KEY_FILE, target.root / KEY_FILE)
            os.chmod(target.root / KEY_FILE, 0o600)
    except BaseException:
        shutil.rmtree(target.root, ignore_errors=True)
        raise
    ok = integrity == "ok" and counts == manifest["counts"]
    return {
        "workspace": target.name,
        "path": str(target.root),
        "verified": ok,
        "integrity": integrity,
        "counts": counts,
        "expected_counts": manifest["counts"],
        "pending_migrations": [m.version for m in pending],
    }
