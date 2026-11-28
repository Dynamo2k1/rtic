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
- **Test status:** `uv run pytest -q` → 220 passed. ruff clean. mypy strict clean.
- **Not implemented yet:** OpenAPI and Burp XML adapters (2b), obligations and coverage (3), MCP server (4), export and
  restore (4b), and everything later.

## Next task
Phase 3: data-only `packs/web-api` control templates (versioned, with WSTG/ASVS identifiers as references only), then
migration 0003 (control_pack, control_template, assessment_obligation with five independent dimensions, attempt,
finding, status history), applicability rules over observed operations, a transactional transition table, and
coverage with visible denominators. Gate: the spec's 100/60/45/20 synthetic case as an exact test.
Alternatively, do Phase 2b (OpenAPI and Burp XML adapters) first if the owner prefers import breadth.

## Known blockers and risks
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
