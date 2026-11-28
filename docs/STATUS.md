# Status

_Last updated: 2026-11-29_

## Verified state
- **Phase 0:** verified (docs/phases/phase-0.md).
- **Phase 1 (foundation):** verified (docs/phases/phase-1.md). Workspace init and doctor; programs; engagements with
  required authorization reference, status lifecycle and designated approvers; versioned scope (draft, rules,
  human-only approval, supersession, withdrawal); deterministic scope classification; append-only audit with
  recorded denials; CLI with `--json`.
- **Test status:** `uv run pytest -q` → 140 passed. ruff clean. mypy strict clean.
- **Not implemented yet:** evidence and imports (Phase 2), obligations and coverage (3), MCP server (4), export and restore
  (4b), and everything later. Nothing beyond Phase 1 should be described as available.

## Next task
Phase 2, first slice: the redaction engine (`rtic/evidence/redaction.py`) with a per-workspace HMAC key, then
migration 0002 (import_batch, source_record, evidence_artifact, asset, interface, operation, parameter,
relationship), then the HAR adapter with dry-run preview, scope classification of every observed host, and
quarantine of out-of-scope entries. Gate: a synthetic HAR imported twice yields no duplicate inventory, and
no `RTICFAKE` secret appears in any model-visible column.

## Known blockers and risks
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
