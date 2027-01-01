# Roadmap

## Toward 0.2
Order: first make results trustworthy and presentable, then read more tools, then exchange data with others. Every
item reads a local file or an existing record; nothing here contacts a target.

| Item | Status |
|---|---|
| MCP contract 1.5: rules first, concise lists, prompts | done |
| Packs with dated references; upgrades that keep work | done |
| Coverage map and burn-up | done |
| CVSS 3.1 and 4.0, weaknesses, editable drafts | done |
| Scanner results apart from findings; Nuclei importer | done (genuine Nuclei output not tested) |
| HTML report and checks before sending | done |
| Evidence quotes checked against the stored text; evidence roles; variants not tried | done |
| Record-health review; `rtic brief` in the terminal | done |
| Importers: ffuf, httpx, subfinder | done (large genuine files not tested) |
| Importer: Prowler, with a cloud pack | done (published samples only) |
| Importer: Nessus | done (published files) |
| Surface map: states, findings, groups, search, table, SVG and PNG | done |
| Views with counts, sorting, batch review | done |
| Retest view; risk acceptance that expires | done |
| WSTG 4.2 pack; WSTG, ASVS 5.0.0 and API Top 10 as checklists | done |
| ASVS Level 1 pack; framework checklist in the report | planned |
| Importer: SARIF | next |
| Offline KEV, EPSS and CWE data; Caido, ZAP, Katana and Amass importers | later |
| Word export; write-up library; recorded attack chains | later |
| Exports for DefectDojo, SARIF, ATT&CK Navigator and BloodHound OpenGraph | later |

Not planned, on purpose: running or replaying tests, pulling from scanner APIs, letting agents decide results, closing
results because a scan did not repeat them, a single security score, a hosted portal, built-in cloud AI.

## Phases to 0.1.0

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
