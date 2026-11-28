"""Workspace lifecycle: init, migrate, doctor. Doctor never prints sensitive content."""

from __future__ import annotations

import os
import sqlite3
import stat
import sys
from typing import Any

from rtic import __version__
from rtic.domain.clock import now_text
from rtic.domain.ids import new_id
from rtic.domain.models import Workspace
from rtic.errors import WorkspaceError
from rtic.evidence.redaction import KEY_FILE, load_or_create_key
from rtic.storage import migrate as migrations
from rtic.storage import repositories as repo
from rtic.storage.db import connect, transaction
from rtic.storage.paths import WorkspacePaths, ensure_private_dir, rtic_home


def init_workspace(
    paths: WorkspacePaths, display_name: str | None = None
) -> tuple[Workspace, bool]:
    """Create (or idempotently re-open) a workspace. Returns ``(workspace, created)``."""
    ensure_private_dir(rtic_home())
    ensure_private_dir(paths.root)
    ensure_private_dir(paths.evidence)
    load_or_create_key(paths.root)
    conn = connect(paths.db)
    try:
        migrations.migrate(conn)
        existing = repo.get_workspace(conn)
        if existing:
            return existing, False
        ws = Workspace(id=new_id("wsp"), name=display_name or paths.name, created_at=now_text())
        with transaction(conn):
            conn.execute(
                "INSERT INTO workspace(id, name, created_at) VALUES (?, ?, ?)",
                (ws.id, ws.name, ws.created_at),
            )
        return ws, True
    finally:
        conn.close()


def migrate_workspace(paths: WorkspacePaths) -> list[int]:
    if not paths.db.exists():
        raise WorkspaceError(f"workspace '{paths.name}' is not initialized", workspace=paths.name)
    conn = connect(paths.db)
    try:
        return migrations.migrate(conn)
    finally:
        conn.close()


def _mode(path: os.PathLike[str] | str) -> str:
    return oct(stat.S_IMODE(os.stat(path).st_mode))


def doctor(paths: WorkspacePaths) -> dict[str, Any]:
    """Report local setup health. Counts and settings only, never record contents."""
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    check("python", sys.version_info >= (3, 12), sys.version.split()[0])
    check("sqlite", sqlite3.sqlite_version_info >= (3, 37, 0), sqlite3.sqlite_version)
    try:
        mem = sqlite3.connect(":memory:")
        mem.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        mem.close()
        check("sqlite_fts5", True, "available")
    except sqlite3.OperationalError:
        check("sqlite_fts5", False, "FTS5 not available in this SQLite build")
    check("rtic_home", True, str(rtic_home()))
    info: dict[str, Any] = {
        "rtic_version": __version__,
        "workspace": paths.name,
        "workspace_path": str(paths.root),
    }
    if not paths.db.exists():
        check("workspace_initialized", False, f"run: rtic init --workspace {paths.name}")
    else:
        check("workspace_initialized", True, str(paths.db))
        dir_mode = _mode(paths.root)
        check("workspace_dir_private", dir_mode == "0o700", dir_mode)
        db_mode = _mode(paths.db)
        check("database_file_private", db_mode == "0o600", db_mode)
        key = paths.root / KEY_FILE
        if key.exists():
            key_mode = _mode(key)
            check("redaction_key_private", key_mode == "0o600", key_mode)
        else:
            check("redaction_key_private", False, "missing; run: rtic init")
        conn = connect(paths.db, read_only=True)
        try:
            try:
                pending = migrations.verify(conn)
                check(
                    "schema",
                    not pending,
                    f"version {migrations.current_version(conn)}"
                    + (f", {len(pending)} pending" if pending else ", up to date"),
                )
            except Exception as exc:
                check("schema", False, str(exc))
            integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
            check("integrity", integrity == "ok", str(integrity))
            fk = conn.execute("PRAGMA foreign_key_check").fetchall()
            check("foreign_keys", not fk, f"{len(fk)} violation(s)")
            jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
            check("journal_mode", jm == "wal", str(jm))
            counts = {
                table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608
                for table in (
                    "program",
                    "engagement",
                    "scope_version",
                    "import_batch",
                    "operation",
                    "evidence_artifact",
                    "audit_event",
                )
            }
            info["counts"] = counts
        finally:
            conn.close()
    info["checks"] = checks
    info["ok"] = all(c["ok"] for c in checks)
    return info
