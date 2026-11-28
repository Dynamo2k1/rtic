# ADR-0008: No target-action capability

- **Status:** accepted (2026-11-28)

## Decision
RTIC contains no code that sends traffic to assessment targets or runs external tools. Specifically:
there is no HTTP client in the runtime, no replay, no scanner start, no shell, no arbitrary file read outside
operator-supplied import paths, no URL fetching during imports (OpenAPI `$ref` resolves only within
the same local file), and no generic SQL or Cypher through any interface.

## Enforcement
- `tests/conftest.py` installs a socket guard for the whole test session. Any `connect` that is not an `AF_UNIX`
  socket fails the test.
- Code review rule in AGENTS.md: new runtime dependencies must not bring network clients into the
  import graph of `rtic` (checked by a test that imports the package and inspects `sys.modules` for common HTTP client modules).

## Consequences
Integration with live tools (Burp, ZAP) is limited to reading files or data the operator exports, or to
read-only history access added after a separate review.
