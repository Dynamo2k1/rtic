# Requirements traceability

Statuses: `not started`, `in progress`, `implemented`, `verified` (the referenced tests ran and passed),
`blocked`, `deferred`. Last verified: 2026-11-29 (`uv run pytest`: 140 passed).

| ID | Requirement (spec §) | Location | Tests | Status |
|---|---|---|---|---|
| R-FND-01 | Fresh install, one command after prerequisites (§15, §19) | `pyproject.toml` | wheel built and installed into a clean venv; `rtic init` + `doctor` (docs/phases/phase-1.md) | verified (manual, recorded) |
| R-FND-02 | Forward-only migrations with checksums; idempotent; tamper and newer-DB detection; rollback on failure (§2.11) | `storage/migrate.py` | `tests/integration/test_migrations.py` | verified |
| R-FND-03 | Workspace data outside the repo, private permissions (§6, §10) | `storage/paths.py`, `storage/db.py` | `test_workspace_file_permissions` | verified |
| R-FND-04 | Stable opaque IDs (§7) | `domain/ids.py` | used throughout; format checked by DB `CHECK` | implemented |
| R-ENG-01 | Engagement requires objective, owner and authorization reference (§5.1) | `application/engagements.py`, migration 0001 | `test_engagement_requires_authorization_reference` | verified |
| R-ENG-02 | Two engagements fully isolated (§9, §14 gate 1) | composite FKs; `ServiceContext.engagement` | `tests/security/test_isolation_and_permissions.py` | verified |
| R-ENG-03 | Optimistic concurrency on mutable records (§11) | `row_version` in engagements and scope | `test_engagement_status_transitions_and_concurrency`, `test_approval_requires_reviewed_row_version` | verified |
| R-SCP-01 | Draft → human approval → new immutable version; history preserved (§9) | `application/scope.py`, triggers | `tests/integration/test_scope_lifecycle.py` | verified |
| R-SCP-02 | Empty scope authorizes nothing; unapproved/expired/not-yet-effective scope never authorizes (§5.1, §9) | `authorization/scope_policy.py` | `tests/unit/test_scope_policy.py` | verified |
| R-SCP-03 | Deterministic allow/deny/needs_review with rule IDs, explanation, policy version, timestamp (§9) | `scope_policy.classify` | `test_decision_is_explained_and_versioned` | verified |
| R-SCP-04 | Exclusions override inclusions (§9) | `scope_policy.classify` | `test_standard_scope` | verified |
| R-SCP-05 | Ambiguous encodings never silently allowed (IDNA, numeric IP forms, userinfo, dot segments, encoded slashes) (§9) | `authorization/targets.py` | `tests/unit/test_targets.py` (incl. Hypothesis properties) | verified |
| R-SCP-06 | Host, wildcard subdomain, CIDR, port/protocol, URL path and asset-id rules (§9) | `targets.py`, `scope_policy.py` | unit tests | verified |
| R-SCP-07 | Scope persists after restart (§14 gate 1) | SQLite | `tests/e2e/test_cli.py::test_phase1_exit_gate_workflow` (separate processes) | verified |
| R-SCP-08 | Permitted and prohibited activities recorded and checked as labels (§9) | `scope_policy.classify` | `test_activities` | verified |
| R-SCP-09 | Structured time-window enforcement (§9) | `constraints_text` (free text only) | none | deferred |
| R-AUT-01 | AI agents cannot approve, review, export or edit scope; enforced in services and not in prompts (§2.6, §11) | `authorization/permissions.py`, `ServiceContext.require` | `test_agent_*`, `test_agent_actor_cannot_approve_via_cli` | verified |
| R-AUT-02 | Only designated human approvers approve (§9) | `scope.approve`, DB trigger | `test_non_designated_human_cannot_approve`, `test_agent_cannot_approve_even_if_listed_by_db_tampering` | verified |
| R-AUD-01 | Attributable, append-only audit of mutations, decisions and denials (§7) | `audit_event`, `ServiceContext.audit/deny` | `test_audit_log_is_append_only`, denial-audit tests | verified |
| R-SEC-01 | Zero network or target traffic from core workflows (§15, §19) | ADR-0008 | socket guard in `tests/conftest.py` and `tests/e2e/guarded_cli.py`; `test_runtime_imports_no_network_clients` | verified |
| R-CLI-01 | Stable CLI with `--json`, actionable errors, exit codes, `doctor` without sensitive data (§17) | `interfaces/cli/` | `tests/e2e/test_cli.py` | verified |
| R-CON-01 | Independent processes contend safely; one winner (§11) | `BEGIN IMMEDIATE`, unique indexes | `test_concurrent_processes_single_draft` | verified |
| R-PERF-01 | Cold CLI start < 2 s; idle < 150 MB RSS (§15) | lazy CLI imports | measured, docs/BENCHMARKS.md | verified (single machine) |
| R-EVD-* | Evidence, redaction, imports (Phase 2) | | | not started |
| R-OBL-* | Obligation engine and coverage (Phase 3) | | | not started |
| R-MCP-* | MCP server (Phase 4) | | | not started |
| R-EXP-* | Export and restore (Phase 4b/5) | | | not started |
