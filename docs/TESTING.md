# Testing

## Commands
```bash
uv run pytest -q                 # everything
uv run pytest tests/unit -q      # fast domain and policy tests
uv run pytest -m "not slow"      # skip slow tests
uv run ruff check src tests && uv run mypy
scripts/smoke.sh                 # CLI end-to-end in a temporary RTIC_HOME, plus a workbench login
cd tests/browser && npm ci && node run.mjs   # workbench in real Chrome (CHROME=/path to override)
scripts/ci.sh                    # all of CI on a fresh clone of HEAD (3.12-3.14, wheel, audit, browser)
scripts/install_check.sh dist/rtic-*.whl 3.12   # clean install of a built wheel
```

## Layers
| Dir | What | Rules |
|---|---|---|
| `tests/unit/` | Domain invariants, state machines, scope normalization and classification, ID format | No I/O. Use Hypothesis for normalization and parsers |
| `tests/integration/` | Storage and services: constraints, isolation, migrations, rollback, concurrency, idempotency | Temporary database per test (`tmp_path`) |
| `tests/security/` | Cross-engagement access, unauthorized approvals, redaction leaks, unsafe input, no network | Must fail closed |
| `tests/e2e/` | Real CLI processes (`subprocess`) against a temporary `RTIC_HOME`, persistence across processes | No mocks of our own code |
| `tests/contract/` | MCP discovery, schemas, limits and errors through a real SDK client (Phase 4) | |
| `tests/browser/` | Workbench workflows in headless Chrome with `playwright-core` and `axe-core` (dev-only npm packages pinned in `package-lock.json`). It seeds a synthetic workspace (`scripts/seed_demo.py`) and launches the real `rtic ui` | Every action is verified against the API; any console error, page error, browser dialog or request outside the workbench origin fails the test; screenshots go to `tests/browser/artifacts/` (git-ignored) |

## Global guards
- `tests/conftest.py` installs a **socket guard**. Any non-`AF_UNIX` `connect`/`connect_ex` raises
  `NetworkAccessDenied`, so a test that tries to reach the network fails. This verifies that core
  workflows generate zero network or target traffic. Tests marked `network_allowed` (the workbench
  HTTP tests) may reach 127.0.0.1 and ::1, and nothing else.
- `RTIC_HOME` is pointed at a temporary directory for every test, so tests never touch user data.

## Fixtures
Regenerate with `python3 scripts/make_fixtures.py` (deterministic). `fixtures/synthetic/` only: hosts under `.test`/`.example`, IPs from 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24 and 2001:db8::/32. Planted fake secrets are prefixed `RTICFAKE` so leak scans can find them.
