# Phase 1: Foundation

**Status:** verified (2026-11-29).

## Exit gate (spec §14) and evidence
| Gate item | Evidence |
|---|---|
| Fresh install | `uv build --wheel`, installed into a new venv with locked runtime deps (`uv export --no-dev`), then `rtic init` and `rtic --json doctor` → `ok: true` |
| Two isolated engagements | `tests/security/test_isolation_and_permissions.py`: classification, version lookup, rule removal across engagements and DB-level FK rejection; restricted context hides other engagements |
| Migration tests | `tests/integration/test_migrations.py`: empty→head, idempotent, checksum tamper, newer-DB rejection, failed migration rollback, pending-migration refusal |
| Persistent scope after restart | `tests/e2e/test_cli.py::test_phase1_exit_gate_workflow` (every call a separate process); `scripts/smoke.sh` |
| Extra: agents cannot approve | service, DB-trigger and CLI tests; denials audited |
| Extra: zero network | socket guard active for all tests, including subprocess CLI runs |

## Commands run and results
```
uv run pytest -q                 → 140 passed
uv run ruff check src tests      → All checks passed
uv run mypy                      → Success: no issues found in 27 source files (strict)
scripts/smoke.sh                 → SMOKE OK
```

## Files
`src/rtic/{errors.py,__main__.py}`, `domain/{ids,clock,enums,models}.py`,
`authorization/{targets,scope_policy,permissions}.py`, `storage/{db,migrate,paths,repositories}.py`,
`storage/migrations/0001_foundation.sql`, `application/{context,workspace,engagements,scope,audit}.py`,
`interfaces/cli/{main,output}.py`, `tests/**`, `scripts/smoke.sh`.

## Known limitations / follow-ups
- Time-window constraints are free text and not enforced (R-SCP-09, deferred).
- Classification calls are audited, which makes classification a write. On a read-only filesystem it fails
  rather than skipping the audit. This is intentional and documented.
- The CLI prints approver actor IDs, not labels (cosmetic).
- No `rtic actor`/config file yet. The actor comes from `--actor`, `$RTIC_ACTOR` or `human:<os user>`.
