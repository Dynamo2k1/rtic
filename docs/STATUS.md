# Status

_Last updated: 2026-11-29 (Phase 2b adapters)_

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
  `web-api@0.1.0`, experimental), assessment contexts, plan generation with explained applicability, five-dimension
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
- **Reports:** verified (docs/phases/phase-5b-reports.md): Markdown, JSON, CSV (obligations, findings).
- **Phase 2b adapters** (docs/phases/phase-2b-adapters.md, ADR-0011):
  - **OpenAPI** (3.0/3.1, Swagger 2.0; JSON or YAML; local `$ref` only): **verified** against five OpenAPI
    Initiative example documents and synthetic fixtures that pass `openapi-spec-validator`. Declared operations
    are kept apart from observed traffic (`declared_count`, `api_definition` evidence).
  - **Burp XML** (*Save items*, defusedxml): **implemented and fixture-tested, not verified**. No real Burp
    export has been tested, so the format is cross-checked only against an independent open-source parser.
  - Migration 0006 (checked table rebuilds), redaction policy `redaction/2` (URL-valued headers) and MCP
    contract v1.2 (additive).
- **Test status:** `uv run pytest -q` → 373 passed. ruff clean. mypy strict clean. `scripts/smoke.sh` → SMOKE OK.
  **Open flake:** 1 of 16 full runs on 2026-11-29 had one failure. Its name was lost because only the last line
  of output was kept. The other 15 runs passed. Together with the single unreproduced failure in Phase 5b, this
  points to a rare timing-sensitive test, most likely among the concurrency or lease tests. When it happens
  again, keep the full pytest output (the `-ra` summary names the test).
- **Not implemented yet:** HTML report; Phase 6 workbench UI;
  Phase 7 release engineering (CI, SBOM, dependency audit). Gemini CLI and MCP Inspector are not tested (not installed).

## Next task
Phase 6: a local, loopback-only workbench over the same application services. It covers the engagement overview,
scope editor, inventory (showing declared versus observed), the obligation matrix, an inert evidence viewer,
timeline and diff. Spec §12 sets the UI acceptance rules: screenshots at three sizes, keyboard-only workflows
and WCAG AA contrast.

Open follow-ups:
- Verify Burp XML against one real *Save items* export of synthetic traffic.
- Show declared-only operations in reports and the brief.

## Known blockers and risks
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
