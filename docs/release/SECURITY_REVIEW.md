# Security review: rtic 0.1.0 (pre-release)

Date: 2026-11-29. Reviewer: the building agent (Claude), working for the owner. **This is not an
independent review**, and it gives no certification (spec §16). Method: the spec §16 release gate, item by
item, plus a pass over every dangerous sink in `src/`, each with evidence that can be re-run.

## Release-gate items
| Item (§16) | Status | Evidence |
|---|---|---|
| Least privilege | Met | Agent actors get VIEW, DRAFT and CLAIM_TASK only; approve, review, import and export are human-only, and denials are audited (ADR-0005; `tests/security/test_isolation_and_permissions.py`). The workbench refuses agent actors, and MCP refuses human actors |
| Server-side membership checks | Met | Every service resolves the engagement and checks permission before reading (`ctx.engagement`, `ctx.require`). Composite foreign keys carry `engagement_id`. There are cross-engagement tests for services, MCP and the workbench (404 for foreign IDs) |
| Data minimization | Met | Response bodies are never stored (hash and size only). API definitions keep names and types, not examples or descriptions. Burp comments are not imported. Out-of-scope entries are quarantined as minimal records or dropped |
| Secret redaction | Met, pattern-based | Redaction happens before persistence: headers, cookies, sensitive fields, secret patterns, URL query values, and URL-valued headers (policy `redaction/2`). Leak scans of every text column run for HAR, Burp, OpenAPI and reports. **Limit:** a secret with no recognizable shape can pass (ADR-0006) |
| No target-action capability | Met | No HTTP client or socket use in `src/` beyond the loopback server bind (grep below). A test socket guard fails any non-loopback connection; the browser tests fail on any request outside the workbench origin (ADR-0008) |
| Safe parsing | Met | defusedxml with entities and external references forbidden. YAML safe loading plus a node budget and depth limit. Local `$ref` only. Size and entry caps everywhere. Hostile-input tests and Hypothesis fuzzing (phase-2b-adapters.md) |
| Restricted exports | Met | Reports, archives and downloads need EXPORT (human-only) and are audited (`report.write`, `report.download`, `archive.export`). Output files are 0600, and existing files are not overwritten without an explicit flag |
| Safe rendering | Met | Markdown and CSV escaping (`reporting/render.py`, Hypothesis tests). The workbench uses only DOM text APIs, with no `innerHTML` (grep below). Strict CSP without `unsafe-inline`. Browser tests show `<script>` and injection text staying literal |
| Atomic writes | Met | One transaction per mutation (`BEGIN IMMEDIATE`). Optimistic concurrency with `row_version`. Reports and archives are written to a temp file then renamed. Imports are atomic batches. Migrations, including table rebuilds, run in one transaction with a foreign-key check |
| Safe logs | Met | The workbench log carries method, path and status only; query strings, and so the login token, are never logged (test). Internal errors return a request ID, not exception text (test). MCP stdout carries protocol only |
| Local-only defaults | Met | Data lives in `~/.local/share/rtic` or `$RTIC_HOME`, never in the repo. MCP runs on stdio only. The workbench binds loopback only and refuses `0.0.0.0`, `::` and LAN addresses. There is no telemetry |
| Dependency pinning | Met | `uv.lock` (hash-pinned; `uv lock --check` in CI). The clean install uses `--require-hashes` from the lock. Browser test dependencies are pinned in `package-lock.json`. CI actions are pinned to commit SHAs |
| Licence review | Met | docs/release/THIRD_PARTY.md: every runtime dependency is permissive (MIT, BSD, Apache-2.0, ISC, PSF, MIT-0). Dev-only axe-core is MPL-2.0 and not distributed. Third-party fixtures are CC BY 4.0 with attribution |
| SBOM | Met | `scripts/release_audit.sh` writes a CycloneDX 1.6 SBOM of the installed runtime environment (38 components); CI uploads it as an artifact |
| Security disclosure contact | **Open (owner)** | SECURITY.md has no contact yet. The owner must add one before any public release; I will not invent one |
| Recovery verification | Met | Export and restore, and backup and restore-backup, with ID, count and hash verification (phase-4b.md). Migrations upgrade a populated older workspace with data and constraints intact (phase-2b) |
| Known critical data exposure or broken isolation | **None known** | Vulnerability audit: 0 known vulnerabilities in 37 runtime packages (pip-audit) and 0 in the npm dev packages (npm audit), 2026-11-29 |

## Sink review (re-run with the commands shown)
- **Dynamic SQL** (`grep -rn "noqa: S608" src`): 20 sites. Each interpolates only constant table or column
  names from code. Restore validates archive column names against the live schema (`PRAGMA table_info`)
  before use, and every value is a bound parameter. FTS input is reduced to quoted terms.
- **Code execution and deserialization:** `grep -rnE "subprocess|os\.system|eval\(|exec\(|pickle|marshal|shell=True|yaml\.load\(" src`
  finds no matches.
- **Network:** `grep -rnE "urlopen|requests\.|http\.client|socket\." src` finds only the workbench
  `socket.AF_INET` bind selection.
- **HTML sinks in the frontend:** `grep -n "innerHTML|outerHTML|insertAdjacentHTML|document.write|eval(|new Function" src/rtic/interfaces/web/static/js/*.mjs`
  finds nothing but a comment.
- **Paths:**
  - Archive member names are allowlisted.
  - Upload names keep only their basename and go to an `O_EXCL` 0600 file in a 0700 directory, removed after use.
  - Static files are served by allowlisted name.
  - Report and archive outputs refuse to overwrite.

## Issues found and fixed during this review
1. **Source package missing from git** (critical for anyone building from the repository). An unanchored
   `evidence/` pattern in `.gitignore` hid `src/rtic/evidence` (the redaction engine) from every commit since
   Phase 2. Wheels built from a clone failed at `rtic init`. The pattern is now anchored, and
   `tests/unit/test_repository_hygiene.py` fails if any project file is git-ignored. The same pattern had also kept
   ruff from linting that module; it is now linted.
2. **Workbench session cross-talk.** Cookies ignore ports, so two workbenches in one browser logged each other
   out. The cookie name now includes the port (test).
3. **Upload file mode.** The file was written, then `chmod`-ed. It is now created 0600 with `O_EXCL`.

## Residual risks (accepted for 0.1, documented)
- **Same OS user:** a malicious process running as the operator can read the database, the redaction key and
  the workbench token (THREAT_MODEL T1/T7). Use full-disk encryption and separate OS accounts.
- **No encryption at rest** for the SQLite database, and raw evidence retention is disabled entirely (ADR-0006).
- **Redaction is pattern- and name-based.** Review exports before sharing them.
- **Supply-chain surface:** the optional `mcp` extra brings Starlette, Uvicorn, httpx, cryptography and
  PyJWT transitively, even though RTIC uses stdio only. Install `rtic` without `[mcp]` if MCP is not needed.
- **Workbench sessions** do not expire while the server runs. Stopping `rtic ui` ends them all. There is no
  rate limiting, and it is not a multi-user server (Phase 9).
- **Burp XML** is verified with Burp Suite Community 2026.3.3 exports only; other versions are untested.
- **The parsers** depend on expat and libyaml. Bugs in those are out of RTIC's control; caps limit the impact.
