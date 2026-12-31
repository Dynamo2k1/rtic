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


SCHEMA5 = Path(__file__).resolve().parents[1] / "fixtures" / "workspace-schema5.sql"
UPGRADED_TABLES = (
    "parameter",
    "evidence_artifact",
    "attempt_evidence",
    "assessment_obligation",
    "control_template",
    "interface",
    "subject_version",
    "change_record",
    "attempt",
)


def test_upgrade_from_a_real_schema5_workspace(tmp_path: Path) -> None:
    """A workspace written by rtic at schema 5 (commit 4076acc; tests/fixtures) upgrades to head:
    every row survives, constraints and triggers still hold, and today's code works on it."""
    db = tmp_path / "rtic.db"
    raw = sqlite3.connect(db)
    # iterdump() writes tables alphabetically, so load with foreign keys off, as a restore would.
    raw.execute("PRAGMA foreign_keys = OFF")
    raw.executescript(SCHEMA5.read_text())
    raw.close()
    conn = connect(db)
    assert migrations.current_version(conn) == 5
    before = {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in UPGRADED_TABLES}
    ids_before = {
        t: {r[0] for r in conn.execute(f"SELECT id FROM {t}")}
        for t in ("parameter", "evidence_artifact", "assessment_obligation", "interface")
    }
    head = len(migrations.available_migrations())
    assert migrations.migrate(conn) == list(range(6, head + 1))
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    after = {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in UPGRADED_TABLES}
    assert after == before and all(before[t] > 0 for t in ("parameter", "attempt_evidence"))
    for t, ids in ids_before.items():
        assert {r[0] for r in conn.execute(f"SELECT id FROM {t}")} == ids, t
    # Constraints survive the rebuilds.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO attempt_evidence(engagement_id, attempt_id, evidence_id)"
            " SELECT engagement_id, attempt_id, 'evd_missing'"
            " FROM attempt_evidence LIMIT 1"
        )
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("UPDATE evidence_artifact SET content = 'x'")
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("UPDATE subject_version SET material = 1")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE parameter SET location = 'nowhere'")
    with pytest.raises(sqlite3.IntegrityError, match="subject not found"):
        conn.execute(
            "INSERT INTO assessment_obligation (id, engagement_id, template_id, subject_type,"
            " subject_id, context_id, scope_version_id, created_at, created_by, updated_at)"
            " SELECT 'obl_00000000000000000000000000', engagement_id, template_id, 'interface',"
            " 'ifc_00000000000000000000000000', context_id, scope_version_id, created_at,"
            " created_by, updated_at FROM assessment_obligation LIMIT 1"
        )
    with pytest.raises(sqlite3.IntegrityError, match="subject is immutable"):
        conn.execute("UPDATE assessment_obligation SET subject_id = subject_id || 'x'")
    kinds = {r[0] for r in conn.execute("SELECT DISTINCT kind FROM interface")}
    assert kinds == {"web_origin"}
    conn.close()
    # Today's services read and extend the upgraded data.
    from rtic.application import obligations as obl
    from rtic.application.context import open_context
    from rtic.storage.paths import WorkspacePaths

    c = open_context(WorkspacePaths(name="v5", root=tmp_path), "human:alice")
    eid = c.conn.execute("SELECT id FROM engagement LIMIT 1").fetchone()[0]
    listed = obl.list_obligations(c, eid, limit=200)["items"]
    assert len(listed) == before["assessment_obligation"] or len(listed) == 200
    assert all(o["subject_label"] for o in listed)


def test_foreign_key_off_migration_is_checked_before_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = migrations.available_migrations

    def with_bad() -> list[migrations.Migration]:
        migs = real()
        sql = (
            migrations.FK_OFF_MARKER + "\n"
            "CREATE TABLE orphan (eng TEXT REFERENCES engagement(id)) STRICT;\n"
            "INSERT INTO orphan VALUES ('eng_does_not_exist');\n"
        )
        return [*migs, migrations.Migration(len(migs) + 1, "orphans", sql)]

    conn = connect(tmp_path / "x.db")
    migrations.migrate(conn)
    monkeypatch.setattr(migrations, "available_migrations", with_bad)
    with pytest.raises(MigrationError, match="foreign key violations in orphan"):
        migrations.migrate(conn)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "orphan" not in tables
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
