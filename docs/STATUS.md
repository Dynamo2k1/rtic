# Status

_Last updated: 2026-12-31 (v0.1.0 released; 0.2 in progress)_

## Verified state
- **Phase 0:** verified (docs/phases/phase-0.md).
- **Phase 1 (foundation):** verified (docs/phases/phase-1.md). Workspace init and doctor; programs; engagements with
  required authorization reference, status lifecycle and designated approvers; versioned scope (draft, rules,
  human-only approval, supersession, withdrawal); deterministic scope classification; append-only audit with
  recorded denials; CLI with `--json`.
- **Phase 2 (evidence and web inventory):** gate verified (docs/phases/phase-2.md). Redaction engine, HAR and JSON/CSV
  inventory adapters, dry-run preview, idempotent imports, quarantine, web inventory (asset → interface → operation →
  parameter), provenance links, typed relationships, FTS search, bounded graph, CLI `import` / `inventory`.
- **Phase 3 (obligations and findings):** gate verified (docs/phases/phase-3.md). Data-only versioned packs (starter
  `web-api@0.2.0`, experimental), assessment contexts, plan generation with explained applicability, five-dimension
  lifecycle with DB-enforced invariants, immutable attempts, agent proposals that need human acceptance, review,
  findings with evidence-gated confirmation, and coverage with explicit denominators.
- **Phase 4 (MCP and continuity):** gate verified with the official SDK client over real stdio subprocesses
  (docs/phases/phase-4.md). There are 15 frozen tools (11 read, 4 draft), a brief resource, and proposals that need human
  decisions (`rtic proposal …`). (Contract v1.1 in Phase 5 adds 6 tools; real-client results are below.)
- **Phase 4b (export and recovery):** verified (docs/phases/phase-4b.md): `rtic export`, `restore`, `backup` and
  `restore-backup`, with full round-trip verification. **The headless MVP (phases 1–4 plus recovery) is complete.**
- **MCP clients:** Claude Code 2.1.332 and Codex CLI 0.166.0 **verified** in non-interactive mode, with the owner's
  approval, against a synthetic workspace (docs/integrations/mcp-clients.md).
- **Phase 5 (historical intelligence):** gate verified (docs/phases/phase-5.md, ADR-0010). Observed-state versions,
  explainable import diff, material-change staleness only for dependent conclusions (and scope changes),
  human triage of false alarms, retest as a new attempt, review-task leases with one winner across processes,
  MCP contract v1.1 (21 tools), archive format v2.
- **Reports:** verified (docs/phases/phase-5b-reports.md): HTML (one offline file), Markdown, JSON, CSV (obligations, findings), and checks before sending.
- **Phase 2b adapters** (docs/phases/phase-2b-adapters.md, ADR-0011):
  - **OpenAPI** (3.0/3.1, Swagger 2.0; JSON or YAML; local `$ref` only): **verified** against five OpenAPI
    Initiative example documents and synthetic fixtures that pass `openapi-spec-validator`. Declared operations
    are kept apart from observed traffic (`declared_count`, `api_definition` evidence).
  - **Burp XML** (*Save items*, defusedxml): **verified** with genuine exports from Burp Suite Community
    2026.3.3 (base64 and plain), produced with the owner's approval in an isolated sandbox from synthetic
    traffic. The inline DTD and the `<time>` format are confirmed.
  - Migration 0006 (checked table rebuilds), redaction policy `redaction/2` (URL-valued headers) and MCP
    contract v1.2 (additive).
- **Phase 6 (local workbench):** gate verified (docs/phases/phase-6.md, ADR-0012). `rtic ui` is loopback-only
  and human-only, uses session, CSRF, Origin and Host checks with a strict CSP, and adds no new runtime
  dependency. 12 working views with keyboard workflows, a command palette, deep links and an inspector. Every
  overview count links to exactly its records.
  - **Browser end-to-end:** 18 tests pass in Chrome. axe finds 0 WCAG A/AA violations in dark and light.
    Screenshots were reviewed at 1440, 1280 and 390 px wide, with no overflow.
  - **HTTP security:** 16 tests over real loopback.
  - **Not built:** research notebook (no data model yet), graph grouping or filters, export field selection.
- **Phase 7 (release engineering):** gate verified for everything automatable (docs/phases/phase-7.md,
  docs/release/CHECKLIST.md).
  - **Install:** clean install from a fresh-clone wheel on Python 3.12, 3.13 and 3.14.
  - **Audit:** 0 known vulnerabilities, a CycloneDX SBOM, and a licence review.
  - **Demo:** reproducible, with a guarded reset.
  - **Security review:** found and fixed a missing package in git, a cookie cross-talk issue and an upload
    file mode.
  - **CI:** the workflow is written with SHA-pinned actions, and its steps run locally (`scripts/ci.sh`).
  - **Open owner items:** security contact, project URLs, version bump, tag and publish. The GitHub CI run is
    pending a push.
- **Scanner results and Nuclei import:** verified with synthetic files (ADR-0016, docs/integrations/nuclei.md); genuine
  Nuclei output is not tested yet. Migration 0010, archive format v4.
- **ffuf, httpx and subfinder import:** verified with synthetic files and published sample lines
  (docs/integrations/web-tools.md, R-ING-13).
- **WSTG pack and framework checklists:** verified (R-COV-02, R-DOM-02). Next: SARIF import (needs a decision about
  repositories as assets), then an ASVS Level 1 pack.
- **Retests and accepted risk:** verified (R-RET-01, R-RET-02, migration 0013, archive format 5).
- **Views, sorting, batch review:** verified (R-UI-11, R-UI-12; counting all views over 48,000 checks takes 0.2 s).
- **Surface map:** verified (R-UI, browser tests; 6,000 operations with 48,000 checks load in 0.2 s).
- **Nessus import:** verified with a synthetic file and 12 published files (docs/integrations/nessus.md, R-ING-15).
- **Prowler import and the `cloud` pack:** verified with a synthetic file and Prowler's published AWS, Azure and Google
  Cloud samples (ADR-0017, docs/integrations/prowler.md, R-ING-14).
- **Proof, baseline and quotes:** done (migration 0011, R-OBL-10 in REQUIREMENTS.md).
- **Test status:** `uv run pytest -q` → 798 passed locally on 2027-01-01 (396 at v0.1.0 on Python 3.12, 3.13 and 3.14). ruff clean. mypy strict clean. `scripts/smoke.sh` → SMOKE OK.
  Browser: `cd tests/browser && npm ci && node run.mjs` → 36 passed. GitHub Actions runs on the private repository
  https://github.com/Dynamo2k1/rtic.
  **Flake resolved:** the rare unexplained failure was `test_db_invariants_hold_without_the_service`. It picked
  "the first" obligation, and IDs created in the same millisecond sort randomly; when that obligation was
  not-applicable, a review UPDATE was legitimately allowed. The first GitHub CI run exposed it, and it
  reproduced locally 10 times in 60 runs. It now selects an applicable obligation explicitly (0 failures in 60).
  The product logic was correct.
- **Not implemented yet:** research notebook. Release owner items are open (docs/release/CHECKLIST.md). Gemini CLI and MCP Inspector are not tested (not installed).

## Next task
v0.1.0 is released (tag `v0.1.0`, GitHub Release, public repository). Work toward 0.2:
1. ~~Auto-import folder~~: done (`rtic watch`, docs/integrations/auto-import.md).
2. ~~Network pack and nmap XML adapter~~: done (ADR-0013, docs/integrations/nmap.md, genuine nmap 7.98
   fixture).
3. ~~Active Directory pack and SharpHound adapter~~: done (ADR-0014, docs/integrations/sharphound.md),
   including the workbench. The cloud pack is not started; Prowler's example OCSF outputs (Apache-2.0) are
   candidate fixtures.
4. Show declared-only operations in reports and the brief.

## Known blockers and risks
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
