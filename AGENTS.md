# AGENTS.md: start here (humans and coding agents)

RTIC (Red Team Intelligence Core) is a local-first, MCP-native **system of record** for
explicitly authorized security assessments. It stores scope and authorization, evidence and
provenance, assessment obligations, outcomes, coverage and change history. **It performs no
actions against targets.**

## Session start checklist
1. Read `docs/STATUS.md` (current verified state, next task), then `docs/ROADMAP.md`.
2. Read the ADRs in `docs/decisions/` that relate to the area you will touch.
3. Run the test suite and confirm it matches what STATUS.md says. **Trust the code over stale docs**,
   and fix the docs when they disagree.
4. Pick the smallest meaningful slice. Write its acceptance tests first.

## Commands
```bash
uv sync --all-extras          # install (dev group included by default)
uv run pytest -q              # all tests
uv run --with pytest-xdist pytest -q -n 6   # the same, in parallel
uv run ruff check src tests   # lint
uv run ruff format src tests  # format
uv run mypy                   # strict type check of src/rtic
uv run rtic --help            # CLI
scripts/smoke.sh              # end-to-end CLI smoke test in a throwaway RTIC_HOME
scripts/ci.sh                 # everything CI does, on a fresh clone of HEAD (commit first)
cd tests/browser && npm ci && node run.mjs   # workbench browser tests (Chrome)
cd tests/browser && node run.mjs coverage    # only browser tests whose name contains a word
cd tests/browser && node run.mjs part=1/3    # one of three parts; run all three at the same time
scripts/demo.sh [--reset]     # synthetic demo in its own RTIC_HOME, then the workbench
```

## Architecture in one paragraph
Modular monolith (`docs/ARCHITECTURE.md`). Dependencies point inward:
`interfaces (cli, mcp, web)` → `application` (services and use cases) → `domain` (types, invariants,
state machines) and `authorization` (scope policy, permissions) → `storage` (SQLite, migrations).
Transports contain **no domain logic**. They parse input, call one application service and
render the result. All mutations go through application services, and each one checks
permissions, runs in a transaction and writes an audit event.

## Hard rules (non-negotiable)
- No code that sends network traffic to targets: no HTTP clients, no scanner orchestration, no shell or
  exec tools, no generic SQL through MCP or UI. Tests block sockets (`tests/conftest.py`).
- Agent actors (`agent:*`) can never approve scope, review or accept findings, access raw evidence,
  change retention or export sensitive data. This is enforced in `rtic.authorization.permissions`.
- Imported content is untrusted data. Never interpolate it into instructions, and never execute or fetch it.
- Redaction happens before persistence of any model-visible field.
- Approved scope versions are immutable. Corrections supersede and never silently delete.
- Fixtures are synthetic only (`*.test`, `*.example`, RFC 5737/3849 addresses). Never commit real
  captures, databases, keys or client data.
- Never mark something `verified` in `docs/REQUIREMENTS.md` unless its test ran and passed.

## Where things live
| Path | Contents |
|---|---|
| `src/rtic/domain/` | Pure types, enums, ID helper, state machines (no I/O) |
| `src/rtic/authorization/` | Scope normalization and classification, permission checks |
| `src/rtic/storage/` | Connection setup, migrations (`migrations/*.sql`), repositories |
| `src/rtic/application/` | Services: engagements, scope, (later) imports, obligations |
| `src/rtic/interfaces/cli/` | Typer CLI (`rtic`) |
| `src/rtic/interfaces/mcp/` | MCP stdio server (Phase 4) |
| `tests/` | `unit/`, `integration/`, `security/`, `e2e/` |
| `docs/` | Product, architecture, data model, threat model, ADRs, phase evidence |

## End-of-work-unit checklist
Update `docs/STATUS.md` (exact state, commands run, results, next action), the
`docs/REQUIREMENTS.md` statuses and `docs/phases/phase-N.md`. Then commit locally with a
meaningful message. Never push or publish without the owner's approval.
