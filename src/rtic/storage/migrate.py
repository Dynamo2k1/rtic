"""Forward-only SQL migrations with checksum verification (ADR-0002)."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from importlib import resources

from rtic.domain.clock import now_text
from rtic.errors import MigrationError

FK_OFF_MARKER = "-- rtic:foreign-keys-off"
_NAME_RE = re.compile(r"^(?P<version>\d{4})_(?P<name>[a-z0-9_]+)\.sql$")


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.sql.encode("utf-8")).hexdigest()


def available_migrations() -> list[Migration]:
    pkg = resources.files("rtic.storage").joinpath("migrations")
    found: list[Migration] = []
    for entry in pkg.iterdir():
        m = _NAME_RE.match(entry.name)
        if m:
            found.append(
                Migration(int(m.group("version")), m.group("name"), entry.read_text("utf-8"))
            )
    found.sort(key=lambda mig: mig.version)
    for expected, mig in enumerate(found, start=1):
        if mig.version != expected:
            raise MigrationError(f"migration sequence gap at {expected:04d}")
    return found


def _statements(sql: str) -> list[str]:
    """Split a script into complete statements (trigger bodies are handled by SQLite)."""
    out: list[str] = []
    buf = ""
    for line in sql.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            stmt = buf.strip()
            if stmt and not all(
                ln.strip().startswith("--") or not ln.strip() for ln in stmt.splitlines()
            ):
                out.append(stmt)
            buf = ""
    if buf.strip() and not all(
        ln.strip().startswith("--") or not ln.strip() for ln in buf.splitlines()
    ):
        raise MigrationError("migration contains an incomplete trailing statement")
    return out


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version INTEGER PRIMARY KEY, name TEXT NOT NULL,"
        " sha256 TEXT NOT NULL, applied_at TEXT NOT NULL) STRICT"
    )


def applied(conn: sqlite3.Connection) -> dict[int, tuple[str, str]]:
    _ensure_table(conn)
    rows = conn.execute("SELECT version, name, sha256 FROM schema_migrations").fetchall()
    return {int(r[0]): (str(r[1]), str(r[2])) for r in rows}


def verify(conn: sqlite3.Connection) -> list[Migration]:
    """Raise on tampering or unknown versions; return the pending migrations."""
    known = {m.version: m for m in available_migrations()}
    done = applied(conn)
    for version, (name, digest) in done.items():
        mig = known.get(version)
        if mig is None:
            raise MigrationError(
                f"database has migration {version:04d} unknown to this rtic version; upgrade rtic"
            )
        if mig.sha256 != digest:
            raise MigrationError(
                f"checksum mismatch for applied migration {version:04d}_{name}; "
                "the migration file or database was modified"
            )
    return [m for v, m in sorted(known.items()) if v not in done]


def migrate(conn: sqlite3.Connection) -> list[int]:
    """Apply pending migrations, each in its own transaction. Returns applied versions."""
    pending = verify(conn)
    done: list[int] = []
    for mig in pending:
        fk_off = mig.sql.startswith(FK_OFF_MARKER)
        if fk_off:
            # Table rebuilds (SQLite's 12-step ALTER procedure). The pragma is a no-op inside a
            # transaction, so it is set before BEGIN and integrity is re-checked before COMMIT.
            conn.execute("PRAGMA foreign_keys = OFF")
        try:
            if _apply(conn, mig, check_foreign_keys=fk_off):
                done.append(mig.version)
        finally:
            if fk_off:
                conn.execute("PRAGMA foreign_keys = ON")
    return done


def _apply(conn: sqlite3.Connection, mig: Migration, *, check_foreign_keys: bool) -> bool:
    """Apply one migration in its own transaction. False if another process applied it first."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        # Re-check inside the write lock: another process may have migrated meanwhile.
        row = conn.execute(
            "SELECT sha256 FROM schema_migrations WHERE version = ?", (mig.version,)
        ).fetchone()
        if row is not None:
            conn.execute("ROLLBACK")
            if row[0] != mig.sha256:
                raise MigrationError(f"checksum mismatch for migration {mig.version:04d}")
            return False
        for stmt in _statements(mig.sql):
            conn.execute(stmt)
        if check_foreign_keys:
            broken = conn.execute("PRAGMA foreign_key_check").fetchmany(5)
            if broken:
                tables = sorted({str(b[0]) for b in broken})
                raise MigrationError(
                    f"migration {mig.version:04d}_{mig.name} left foreign key violations in "
                    + ", ".join(tables)
                )
        conn.execute(
            "INSERT INTO schema_migrations(version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
            (mig.version, mig.name, mig.sha256, now_text()),
        )
    except BaseException as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if isinstance(exc, MigrationError):
            raise
        raise MigrationError(f"migration {mig.version:04d}_{mig.name} failed: {exc}") from exc
    conn.execute("COMMIT")
    return True


def current_version(conn: sqlite3.Connection) -> int:
    done = applied(conn)
    return max(done) if done else 0
