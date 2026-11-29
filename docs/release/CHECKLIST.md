# Release checklist: rtic 0.1.0

Run `scripts/ci.sh` on a clean commit. It clones HEAD and runs every automated item below. Owner items
need a human decision and are never done by an agent.

## Automated (verified 2026-11-29 on the Phase 7 commit; see docs/phases/phase-7.md)
- [x] `uv lock --check`: the lockfile matches pyproject.
- [x] Lint, format, strict types: `ruff check`, `ruff format --check`, `mypy` (strict).
- [x] Tests on Python 3.12, 3.13 and 3.14: `pytest` (396 each).
- [x] Smoke: CLI end-to-end, plus workbench login and the DNS-rebinding refusal.
- [x] Workbench in Chrome: 18 end-to-end tests, axe 0 violations (dark and light), screenshots at three sizes.
- [x] Build wheel and sdist from a fresh clone (`uv build`). The wheel contains the code, static assets,
      migrations and packs; the sdist contains no `node_modules`, artifacts or data.
- [x] Clean install from the wheel into new venvs on 3.12, 3.13 and 3.14, with dependencies from the lock and
      hashes required. The installed CLI completes a full workflow; the MCP stdio handshake lists 21 tools; the
      workbench serves its assets and API (`scripts/install_check.sh`).
- [x] Dependency audit: 0 known vulnerabilities (pip-audit, 37 runtime packages; npm audit of the dev packages).
- [x] SBOM: CycloneDX 1.6, 38 components (`scripts/release_audit.sh`).
- [x] Licence review: docs/release/THIRD_PARTY.md.
- [x] Reproducible demo: `scripts/demo.sh --reset --seed-only` twice gives identical counts and coverage.
      Reset refuses directories without the demo marker.
- [x] Security review: docs/release/SECURITY_REVIEW.md, with three issues found and fixed.
- [x] Docs agree: README, STATUS, ROADMAP, REQUIREMENTS, CHANGELOG, phase evidence.

## Not run here (needs the owner's infrastructure)
- [x] GitHub Actions run of `.github/workflows/ci.yml` on the private repository Dynamo2k1/rtic, pushed with the
      owner's approval. The first run found a nondeterministic test (fixed); see STATUS.md.

## Owner decisions (open)
- [x] Security contact in SECURITY.md: dynamo89247@gmail.com and GitHub private vulnerability reporting.
- [x] Repository URL and project URLs in `pyproject.toml` (`[project.urls]`): github.com/Dynamo2k1/rtic.
- [x] Version 0.1.0 in `pyproject.toml` and `src/rtic/__init__.py`; CHANGELOG section dated 2026-11-29.
- [x] Tag `v0.1.0`, a GitHub Release with the wheel, sdist and SBOM, and the repository made public (owner
      approval 2026-11-29). **Not done:** PyPI upload (the owner has not asked for it).
- [x] Burp adapter verified with genuine Burp Suite Community 2026.3.3 *Save items* exports of synthetic traffic.
- [ ] Optional: an independent security review before wider use.
