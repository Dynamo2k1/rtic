# Phase 7: Release engineering

Date: 2026-11-29. Gate (spec §14): clean installation from the packaged artifact, a reproducible demo, a
security review and a completed release checklist (docs/release/CHECKLIST.md).

## Delivered
- `.github/workflows/ci.yml`:
  - a test matrix on Python 3.12, 3.13 and 3.14 (lock check, lint, format, strict types, tests, smoke);
  - the workbench in Chrome, uploading screenshots;
  - build, clean install on 3.12 and 3.14, audit and SBOM, uploading the artifacts.
  - Least-privilege `contents: read`, `persist-credentials: false`, and every action pinned to a commit SHA.
- `scripts/ci.sh`: the same steps locally, on a **fresh clone of HEAD**.
- `scripts/install_check.sh`:
  - creates a new venv and installs the locked runtime dependencies with `--require-hashes`, then the wheel
    with `--no-deps`;
  - asserts `rtic` imports from site-packages, not the source tree;
  - runs a full CLI workflow (HAR, OpenAPI, Burp, plan, coverage, report, export, doctor), an MCP stdio
    handshake and a workbench login.
- `scripts/release_audit.sh`: pip-audit (pinned, via uvx), a CycloneDX SBOM of the installed runtime
  environment, a licence table from package metadata, and npm audit of the dev-only browser packages.
- `scripts/demo.sh`: a synthetic demo in its own `RTIC_HOME` with a marker file, and a one-command
  `--reset` that refuses unmarked directories.
- docs/release/: CHECKLIST.md, SECURITY_REVIEW.md, THIRD_PARTY.md.
- Contributor workflow: CONTRIBUTING.md, AGENTS.md and README sections on the demo and wheel install.

## What the gate found
1. **The redaction engine was never committed** (`src/rtic/evidence`). An unanchored `evidence/` line in
   `.gitignore` matched it. Every test passed in the working tree, but a clone could not run (`rtic init`:
   `ModuleNotFoundError`). Only installing from an artifact built from git exposed it. Fixed in commit
   `9a2bcd3`, with a regression test (`test_no_project_file_is_git_ignored`). The same pattern had also
   hidden the module from ruff; it is now linted.
2. **The MCP stdio environment.** The SDK's stdio client starts servers with a minimal environment.
   `RTIC_HOME` must be passed in the client's `env`, as docs/integrations/mcp-clients.md already instructs.
   This was the check script's mistake, not a product bug.
3. **Review findings:** two workbench sessions cross-talked through a shared cookie name (now per port), and
   upload files were created before `chmod` (now `O_EXCL` 0600). See SECURITY_REVIEW.md.

## Evidence (2026-11-29)
| Check | Result |
|---|---|
| Tests on 3.12.14, 3.13.15 and 3.14.4 | 391 passed on each (separate environments from the lock) |
| Clean install from a fresh-clone wheel on 3.12, 3.13 and 3.14 | INSTALL CHECK OK on each: 40 locked dependencies; HAR 10, OpenAPI 8 and Burp 10 accepted; 112 obligations planned; schema 6; MCP 21 tools; workbench assets and API served |
| Known vulnerabilities | 0 in 37 runtime packages (pip-audit 2.9.0); 0 in npm dev packages |
| SBOM | CycloneDX 1.6, 38 components (cyclonedx-bom 7.1.0) |
| Licences | all runtime dependencies permissive (THIRD_PARTY.md) |
| Demo reproducibility | two `--reset` builds give identical counts and coverage (120 obligations, 47 applicable, 5 stale, 1 evidence-reviewed); reset of an unmarked directory refused, with its contents kept |
| `scripts/ci.sh` on the Phase 7 commit | see STATUS.md "Test status" |

## Not done, and why
- **CI on GitHub:** run after the owner approved a private repository (Dynamo2k1/rtic). The first run
  caught a nondeterministic test that local runs had hit only rarely; it is fixed.
- **Owner decisions are open:** security contact, project URLs, the version bump to 0.1.0, tagging and
  publishing (CHECKLIST.md).
- **Platforms:** macOS and Windows are untested. Chrome is the only browser tested.
- **No independent security review.**
