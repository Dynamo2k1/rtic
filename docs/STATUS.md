# Status

_Last updated: 2026-11-29 (Phase 5)_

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
- **Test status:** `uv run pytest -q` → 313 passed. ruff clean. mypy strict clean. `scripts/smoke.sh` → SMOKE OK.
- **Not implemented yet:** OpenAPI and Burp XML adapters (2b); HTML report; Phase 6 workbench UI;
  Phase 7 release engineering (CI, SBOM, dependency audit). Gemini CLI and MCP Inspector are not tested (not installed).

## Next task
The OpenAPI (JSON and YAML, local `$ref` only, `yaml.safe_load`) and Burp XML (`defusedxml`) adapters, with
genuine-format synthetic fixtures and documented compatibility (spec §10: an adapter counts as implemented only
after testing with genuine format fixtures). Then Phase 6: a local, loopback-only workbench (engagement overview,
scope editor, inventory, matrix, evidence viewer, timeline and diff) over the same application services.

## Known blockers and risks
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
