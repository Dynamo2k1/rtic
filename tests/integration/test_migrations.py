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


def test_upgrade_rebuilds_tables_and_keeps_data_and_constraints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """0006 rebuilds parameter and evidence_artifact. Data recorded under schema 5 survives, and
    foreign keys and triggers still hold afterwards."""
    import helpers
    from rtic.application import imports as imp
    from rtic.application import obligations as obl

    real = migrations.available_migrations
    monkeypatch.setattr(migrations, "available_migrations", lambda: real()[:5])
    c = helpers.ctx(helpers.workspace("upgrade"))
    assert migrations.current_version(c.conn) == 5
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",))
    fixtures = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
    imp.import_file(c, eng.id, fixtures / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    item = obl.list_obligations(c, eng.id, filters={"applicability": "applicable"}, limit=1)[
        "items"
    ][0]
    evd = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    obl.record_attempt(
        c,
        eng.id,
        item["id"],
        obl.AttemptInput.model_validate(
            {"outcome": "no_issue_observed", "summary": "s", "evidence_ids": [evd]}
        ),
        item["row_version"],
    )
    tables = ("parameter", "evidence_artifact", "attempt_evidence", "operation")
    before = {t: c.conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in tables}
    c.conn.close()

    monkeypatch.setattr(migrations, "available_migrations", real)
    conn = connect(c.paths.db)
    assert migrations.migrate(conn) == [6]
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    for t in ("parameter", "evidence_artifact", "attempt_evidence"):
        assert [tuple(r) for r in conn.execute(f"SELECT * FROM {t} ORDER BY 1")] == [
            tuple(r) for r in before[t]
        ]
    ops = conn.execute("SELECT * FROM operation ORDER BY 1").fetchall()
    assert [tuple(r)[:-1] for r in ops] == [tuple(r) for r in before["operation"]]
    assert all(r["declared_count"] == 0 for r in ops)
    # Constraints survive the rebuild.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO attempt_evidence SELECT engagement_id, attempt_id, 'evd_missing'"
            " FROM attempt_evidence LIMIT 1"
        )
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("UPDATE evidence_artifact SET content = 'x'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE parameter SET location = 'nowhere'")
    conn.execute("UPDATE parameter SET location = 'path' WHERE rowid = 1")  # new value allowed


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
