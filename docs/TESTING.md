# Testing

## Commands
```bash
uv run pytest -q                 # everything
uv run pytest tests/unit -q      # fast domain and policy tests
uv run pytest -m "not slow"      # skip slow tests
uv run ruff check src tests && uv run mypy
scripts/smoke.sh                 # CLI end-to-end in a temporary RTIC_HOME
```

## Layers
| Dir | What | Rules |
|---|---|---|
| `tests/unit/` | Domain invariants, state machines, scope normalization and classification, ID format | No I/O. Use Hypothesis for normalization and parsers |
| `tests/integration/` | Storage and services: constraints, isolation, migrations, rollback, concurrency, idempotency | Temporary database per test (`tmp_path`) |
| `tests/security/` | Cross-engagement access, unauthorized approvals, redaction leaks, unsafe input, no network | Must fail closed |
| `tests/e2e/` | Real CLI processes (`subprocess`) against a temporary `RTIC_HOME`, persistence across processes | No mocks of our own code |
| `tests/contract/` | MCP discovery, schemas, limits and errors through a real SDK client (Phase 4) | |

## Global guards
- `tests/conftest.py` installs a **socket guard**. Any non-`AF_UNIX` `connect`/`connect_ex` raises
  `NetworkAccessDenied`, so a test that tries to reach the network fails. This verifies that core
  workflows generate zero network or target traffic.
- `RTIC_HOME` is pointed at a temporary directory for every test, so tests never touch user data.

## Fixtures
Regenerate with `python3 scripts/make_fixtures.py` (deterministic). `fixtures/synthetic/` only: hosts under `.test`/`.example`, IPs from 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24 and 2001:db8::/32. Planted fake secrets are prefixed `RTICFAKE` so leak scans can find them.
