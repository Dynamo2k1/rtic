# Product

**One sentence:** RTIC keeps the durable, evidence-backed record of an authorized security
assessment (scope, observed assets, what was assessed under which context, outcomes, and what
changed) so that any human or AI client can resume the work without the previous conversation.

Tools collect information. People and AI interpret it. RTIC preserves the evidence, decisions,
coverage and history that must outlive both.

## Personas
- **Solo researcher.** Imports Burp/HAR history, labels test-account contexts, checks coverage,
  saves conclusions and resumes the next day in another AI client.
- **Red team operator.** Records exercise objectives, imports approved inventories and results, and
  maintains the timeline and review evidence.
- **Assessment lead.** Reviews authorization, coverage gaps, blocked work, disputed findings and
  export bundles across engagements.

## Core journey (spec §5)
1. Create a workspace and an engagement with an objective, owner, dates and authorization reference. Draft a
   scope, and have a human approve the version. An empty scope authorizes nothing.
2. Import an operator-selected artifact (HAR, OpenAPI, Burp XML, JSON/CSV inventory), with a dry-run
   preview, redaction and scope classification. Nothing is fetched or executed.
3. Normalize the data into assets, interfaces, operations and parameters, keeping raw aliases and provenance. Out-of-scope
   references are quarantined.
4. Generate a reviewable control-assessment plan from versioned data-only packs, with the rationale for
   applicable, N/A or unknown.
5. The operator works with external tools and records attempts, evidence, context and outcomes, including
   negative and inconclusive outcomes.
6. An AI client reads bounded, redacted context through MCP and submits attributed drafts. It has no approval authority.
7. Coverage is calculated with visible denominators and separate unknown and stale counts.
8. Re-import shows diffs and marks dependent conclusions stale. A retest is a new attempt.
9. Export a reproducible package and a report, and restore it in an isolated workspace.

## v0.1 scope (first headless MVP = spec phases 1–4, plus basic export and restore)
| In | Out (non-goals) |
|---|---|
| Workspace, program, engagement, versioned scope with approval | Exploitation, payload generation, attack-chain execution |
| Deterministic scope classification (allow / deny / needs_review) | Credential collection, cracking, persistence, evasion, C2 |
| Redaction-first evidence metadata and hashing | Any network request to targets; scanner orchestration |
| HAR, OpenAPI (local refs only), Burp XML, JSON/CSV inventory import | Arbitrary shell, SQL, file or HTTP access via MCP |
| Web/API inventory with stable operation identity | Fabricated "security scores" |
| Obligation engine with 5 independent dimensions and honest coverage | Mandatory cloud, AI model, Docker or database daemon |
| MCP stdio server: read, draft and coordination tools | AI self-approval of anything |
| CLI with `--json`, `doctor` | Team server, public listeners (future, Phase 9) |

Later: history and diff (Phase 5), workbench UI (Phase 6), release engineering (Phase 7), more
domain packs (Phase 8), and team mode (Phase 9).

## Product principles
Evidence before assertion. Fail closed on authorization. Keep unknown, blocked and inconclusive states
first-class. Small, local and boring tech. A human with no AI client can do everything.
