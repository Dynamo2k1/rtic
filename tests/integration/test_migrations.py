from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from rtic.application.context import open_context
from rtic.application.workspace import init_workspace
from rtic.errors import MigrationError, WorkspaceError
from rtic.storage import migrate as migrations
from rtic.storage.db import connect
from rtic.storage.paths import workspace_paths


def test_fresh_database_migrates_to_head(tmp_path: Path) -> None:
    conn = connect(tmp_path / "x.db")
    applied = migrations.migrate(conn)
    head = len(migrations.available_migrations())
    assert applied == list(range(1, head + 1))
    assert migrations.current_version(conn) == head
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_migrate_is_idempotent(tmp_path: Path) -> None:
    conn = connect(tmp_path / "x.db")
    migrations.migrate(conn)
    assert migrations.migrate(conn) == []


def test_checksum_tamper_detected(tmp_path: Path) -> None:
    conn = connect(tmp_path / "x.db")
    migrations.migrate(conn)
    conn.execute("UPDATE schema_migrations SET sha256 = ? WHERE version = 1", ("0" * 64,))
    with pytest.raises(MigrationError, match="checksum mismatch"):
        migrations.verify(conn)


def test_database_from_newer_version_rejected(tmp_path: Path) -> None:
    conn = connect(tmp_path / "x.db")
    migrations.migrate(conn)
    conn.execute("INSERT INTO schema_migrations VALUES (999, 'future', ?, 'x')", ("a" * 64,))
    with pytest.raises(MigrationError, match="unknown to this rtic version"):
        migrations.verify(conn)


def test_failed_migration_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = migrations.available_migrations

    def broken() -> list[migrations.Migration]:
        migs = real()
        bad = migrations.Migration(
            len(migs) + 1, "broken", "CREATE TABLE half_done (x INTEGER);\nTHIS IS NOT SQL;\n"
        )
        return [*migs, bad]

    conn = connect(tmp_path / "x.db")
    migrations.migrate(conn)
    monkeypatch.setattr(migrations, "available_migrations", broken)
    with pytest.raises(MigrationError):
        migrations.migrate(conn)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "half_done" not in tables


def test_open_context_refuses_pending_migrations(monkeypatch: pytest.MonkeyPatch) -> None:
    paths = workspace_paths("w")
    init_workspace(paths)
    real = migrations.available_migrations

    def extra() -> list[migrations.Migration]:
        migs = real()
        return [*migs, migrations.Migration(len(migs) + 1, "next", "CREATE TABLE t2 (x);\n")]

    monkeypatch.setattr(migrations, "available_migrations", extra)
    with pytest.raises(WorkspaceError, match="pending migration"):
        open_context(paths, "human:a")


def test_workspace_file_permissions() -> None:
    paths = workspace_paths("perm")
    init_workspace(paths)
    assert oct(paths.root.stat().st_mode & 0o777) == "0o700"
    assert oct(paths.db.stat().st_mode & 0o777) == "0o600"
    assert oct(paths.evidence.stat().st_mode & 0o777) == "0o700"


def test_init_is_idempotent() -> None:
    paths = workspace_paths("again")
    ws1, created1 = init_workspace(paths)
    ws2, created2 = init_workspace(paths)
    assert created1 and not created2
    assert ws1.id == ws2.id


def test_single_workspace_row_enforced() -> None:
    paths = workspace_paths("single")
    init_workspace(paths)
    conn = connect(paths.db)
    with pytest.raises(sqlite3.IntegrityError, match="already initialized"):
        conn.execute("INSERT INTO workspace VALUES ('wsp_01JDX9W3K8Q4V7T2M5N6P8R0SA', 'x', 'y')")


def test_invalid_workspace_name() -> None:
    with pytest.raises(WorkspaceError):
        workspace_paths("../escape")
