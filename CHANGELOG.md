# Changelog

All notable changes to this project are documented here. The project follows semantic versioning
once 0.1.0 is released.

## [Unreleased]
### Added
- Reports: `rtic report --format markdown|json|csv-obligations|csv-findings` with the statements §13 requires,
  separate outcome categories, formula-injection-safe CSV and escaped Markdown (human only, audited).
- MCP client verification: Claude Code 2.1.332 and Codex CLI 0.166.0 pass discovery, read, idempotent draft,
  error-path, lease, restart and cross-client checks against a synthetic workspace (docs/integrations/mcp-clients.md).
- Phase 5 historical intelligence: observed-state versions of assets and operations (migration 0005),
  deterministic material-change rules (ADR-0010), staleness of dependent conclusions with change records and
  reasons (also on scope changes), human triage (`rtic change confirm|dismiss`), retests as new attempts,
  `rtic import diff`, `rtic inventory versions`, review-task leases (`rtic task …`), MCP contract v1.1 (+6 tools),
  archive format v2 (v1 still restores), and the `web-a-revised.har` fixture.
- Phase 4b export and recovery: `rtic export` (redacted `.rticx` archive with manifest and hashes), `rtic restore`
  (validated, collision-aware, verified restore into an isolated workspace), `rtic backup` and
  `rtic restore-backup` (SQLite online backup plus key and manifest, verified restore).
- Phase 4 MCP server (`rtic mcp serve --actor agent:<client>`, stdio, contract v1): 11 bounded read tools and 4 draft
  tools, an engagement brief resource, unknown-argument rejection, untrusted-content labeling, engagement
  restriction, and idempotent attributable proposals with human decisions (`rtic proposal list|accept|reject`).
- Phase 3 obligations: data-only versioned control packs (starter `web-api@0.1.0`, experimental), assessment
  contexts, explained plan generation, five-dimension obligation lifecycle with DB-enforced invariants, immutable
  attempts, AI proposals requiring human acceptance, review, evidence-gated findings, and coverage with explicit
  denominators (`rtic pack|context|plan|obligation|finding|coverage`).
- Phase 2 evidence and web inventory: redaction engine (headers, cookies, sensitive fields, secret patterns,
  unparsed-body name/value redaction, keyed fingerprints), HAR and JSON/CSV inventory imports with dry-run preview,
  idempotency, scope classification, quarantine or drop of out-of-scope entries, web inventory with provenance,
  typed relationships, FTS search, and CLI `rtic import` and `rtic inventory`.
- Phase 1 foundation: workspace init/migrate/doctor, programs, engagements (required authorization
  reference, status lifecycle, designated human approvers), versioned scope with human-only approval,
  deterministic scope classification (allow / deny / needs_review), append-only audit log including denials,
  and the `rtic` CLI with `--json`.
