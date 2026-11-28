# Status

_Last updated: 2026-11-29_

## Verified state
- **Phase 0:** verified (docs/phases/phase-0.md).
- **Phase 1 (foundation):** verified (docs/phases/phase-1.md). Workspace init and doctor; programs; engagements with
  required authorization reference, status lifecycle and designated approvers; versioned scope (draft, rules,
  human-only approval, supersession, withdrawal); deterministic scope classification; append-only audit with
  recorded denials; CLI with `--json`.
- **Phase 2 (evidence and web inventory):** gate verified (docs/phases/phase-2.md). Redaction engine, HAR and JSON/CSV
  inventory adapters, dry-run preview, idempotent imports, quarantine, web inventory (asset → interface → operation →
  parameter), provenance links, typed relationships, FTS search, bounded graph, CLI `import` / `inventory`.
- **Phase 3 (obligations and findings):** gate verified (docs/phases/phase-3.md). Data-only versioned packs (starter
  `web-api@0.1.0`, experimental), assessment contexts, plan generation with explained applicability, five-dimension
  lifecycle with DB-enforced invariants, immutable attempts, agent proposals that need human acceptance, review,
  findings with evidence-gated confirmation, and coverage with explicit denominators.
- **Phase 4 (MCP and continuity):** gate verified with the official SDK client over real stdio subprocesses
  (docs/phases/phase-4.md). There are 15 frozen tools (11 read, 4 draft), a brief resource, and proposals that need human
  decisions (`rtic proposal …`). Claude Code 2.1.332 and Codex CLI 0.166.0 are installed but **not tested**, because
  that needs owner approval to edit client config and use model quota.
- **Test status:** `uv run pytest -q` → 272 passed. ruff clean. mypy strict clean.
- **Not implemented yet:** OpenAPI and Burp XML adapters (2b), export and restore (4b), history and diff and leases (5),
  workbench (6), release engineering (7).

## Next task
Phase 4b, basic export and recovery (completes the headless MVP per spec §14): a versioned JSON engagement archive
(manifest, schema version, hashes; redacted evidence only), `rtic export` (human only, audited), `rtic restore` into
an isolated workspace with ID, count, link and hash verification, plus consistent SQLite backup (`rtic backup`, via the
`sqlite3` backup API) with a tested restore.

## Known blockers and risks
- Third-party MCP client verification needs the owner's go-ahead (see docs/integrations/mcp-clients.md).
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
