# Roadmap

Statuses: `not started`, `in progress`, `implemented`, `verified`, `blocked`, `deferred`.
A phase is `verified` only when its exit-gate tests ran and passed (evidence in `docs/phases/`).

| Phase | Deliverable | Exit gate | Status |
|---|---|---|---|
| 0 | Research, decisions, threat model, ADRs, traceability | Architecture accepted with assumptions, non-goals, test plan and traceability matrix | verified |
| 1 | Package, CLI, migrations, domain model, audit events, isolation, scope draft and approval, scope classification | Fresh install; two isolated engagements; migration tests; scope persists after restart; agent cannot approve | verified |
| 2 | Redaction, evidence metadata, HAR and JSON/CSV imports, operation identity, relationships, preview, dedup; then OpenAPI and Burp XML | Fixture imported twice without duplicates; provenance preserved; no plaintext secrets in model-visible columns | verified for HAR, JSON/CSV inventory and OpenAPI (OAI examples plus synthetic fixtures). Burp XML implemented and fixture-tested, not yet verified against a real Burp export |
| 3 | Versioned web-api control pack, applicability, attempts and results, state machine, review, coverage | Denominator and lifecycle tests including the spec's 100/60/45/20 case; blocked, unknown and negative outcomes retained | verified |
| 4 | MCP stdio server (read, draft, coordination), permissions, bounded retrieval, client setup | Real MCP roundtrip; restart persistence; cross-process state; forbidden writes rejected | verified with the SDK client; Claude Code and Codex CLI not yet tested |
| 4b | Basic JSON archive export and restore | Restore into a clean workspace with matching IDs, counts and hashes | verified |
| 5 | Asset versions, diff, staleness, retest, review-task leases, audit views, full export | Changed fixture flags only dependent records; concurrent claims consistent | **verified** (docs/phases/phase-5.md) |
| 6 | Local workbench UI | Browser end-to-end tests, screenshots, accessibility checks | verified (docs/phases/phase-6.md); research notebook, graph grouping and export field selection not built |
| 7 | Release engineering (CI, SBOM, packaging, benchmarks) | Clean install from wheel; security review; release checklist | verified for automated items (docs/phases/phase-7.md); owner items open (contact, URLs, version, publish) |
| 8 | Domain packs (network, identity, cloud, code, ...) | Per-pack schema, fixtures, tests | deferred |
| 9 | Team mode | Separate threat model and approval | deferred |
