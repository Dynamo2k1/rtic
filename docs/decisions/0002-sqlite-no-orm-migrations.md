# ADR-0002: SQLite via stdlib, no ORM, hand-written forward migrations

- **Status:** accepted (2026-11-28)

## Context
We need one canonical local database with transactions, constraints, full-text search and no daemon.
Local SQLite is 3.46.1 with FTS5 available.

## Alternatives
SQLAlchemy plus Alembic (heavier, and hides SQL); an embedded key-value store (no relational integrity);
PostgreSQL (needs a daemon, which the spec forbids).

## Decision
- Use the stdlib `sqlite3` module. Each connection sets `PRAGMA foreign_keys=ON`, `journal_mode=WAL`,
  `busy_timeout=5000` and `synchronous=NORMAL`. Write transactions use `BEGIN IMMEDIATE`.
- Migrations are numbered SQL files in `rtic/storage/migrations/`. They are applied in order in a single
  transaction each, and recorded with their SHA-256 in `schema_migrations`. A checksum mismatch on an
  applied migration is a hard error. Migrations are forward-only, and recovery is restore from backup.
- Engagement isolation is enforced by composite foreign keys `(engagement_id, id)` as well as
  service checks.
- The audit table is append-only, enforced by triggers that `RAISE(ABORT)` on UPDATE or DELETE.

## Consequences
- SQL is explicit and reviewable. Repositories are small hand-written functions.
- WAL needs local storage. Network filesystems are unsupported (see the SQLite documentation on WAL), and
  this is documented for users.
- Team or multi-host operation is out of scope until Phase 9.
