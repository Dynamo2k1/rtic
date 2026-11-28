# Changelog

All notable changes to this project are documented here. The project follows semantic versioning
once 0.1.0 is released.

## [Unreleased]
### Added
- Phase 2 evidence and web inventory: redaction engine (headers, cookies, sensitive fields, secret patterns,
  unparsed-body name/value redaction, keyed fingerprints), HAR and JSON/CSV inventory imports with dry-run preview,
  idempotency, scope classification, quarantine or drop of out-of-scope entries, web inventory with provenance,
  typed relationships, FTS search, and CLI `rtic import` and `rtic inventory`.
- Phase 1 foundation: workspace init/migrate/doctor, programs, engagements (required authorization
  reference, status lifecycle, designated human approvers), versioned scope with human-only approval,
  deterministic scope classification (allow / deny / needs_review), append-only audit log including denials,
  and the `rtic` CLI with `--json`.
