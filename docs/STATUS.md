# Status

_Last updated: 2026-11-29_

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
- **Test status:** `uv run pytest -q` → 261 passed. ruff clean. mypy strict clean.
- **Not implemented yet:** OpenAPI and Burp XML adapters (2b), MCP server (4), export and restore (4b), and everything
  later.

## Next task
Phase 4, MCP and continuity. First freeze the tool contracts in `docs/MCP.md`. Then inspect the installed `mcp`
2.3.0 SDK API (`mcp.server.MCPServer`, client side). Then build `rtic mcp serve --actor agent:<client>
[--engagement <id>...]` over stdio with read tools (list_engagements, get_engagement_context, get_scope,
classify_scope, search_records, get_record, get_relationships, get_coverage, list_obligations, get_history) and draft
tools (propose_observation, propose_obligation, add_review_note, submit_attempt_record), plus bounded output,
cursors, request IDs and safe errors. Gate: a real SDK client roundtrip in tests, restart persistence,
cross-process state, and rejection of forbidden writes.

## Known blockers and risks
- HAR 1.2 spec page unreachable (expired certificate). Find an alternative primary source.
- The network to PyPI is slow and unreliable. `uv sync` may need `UV_HTTP_TIMEOUT=600`.
