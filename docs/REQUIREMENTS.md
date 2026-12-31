# Requirements traceability

Statuses: `not started`, `in progress`, `implemented`, `verified` (the referenced tests ran and passed),
`blocked`, `deferred`. Last verified: 2026-11-29 (`uv run pytest`: 284 passed).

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
| R-EVD-01 | Redaction before persistence: auth headers, cookies, sensitive fields, secret patterns, email; keyed fingerprints (§10) | `evidence/redaction.py` | `tests/unit/test_redaction.py`, `test_no_plaintext_secrets_anywhere` | verified |
| R-EVD-02 | Evidence hashes: original vs derived kept separately; immutable evidence (§10) | `evidence_artifact`, `imports._evidence` | `test_evidence_hashes_and_immutability` | verified |
| R-EVD-03 | Raw retention opt-in only; disabled until encrypted storage exists (§10) | DB `CHECK (raw_retained = 0)` | schema | implemented (raw retention deferred) |
| R-EVD-04 | Imported content inert and labeled untrusted (§10, §11) | evidence `_notice`, `inventory.UNTRUSTED_NOTICE` | `test_prompt_injection_text_is_labeled_data` | verified |
| R-ING-01 | Pipeline: validate → preview → redact → normalize → classify → atomic commit → summary with warnings (§10) | `application/imports.py` | `tests/integration/test_imports.py` | verified |
| R-ING-02 | Dry run equals commit and writes nothing (§10) | `_DryRun` rollback | `test_dry_run_writes_nothing_and_matches_commit` | verified |
| R-ING-03 | Idempotent re-import; no duplicate inventory; distinct sources traceable (§7, §14 gate 2) | idempotency key, natural-key upserts | `test_reimport_is_idempotent_and_distinct_sources_traceable` | verified |
| R-ING-04 | Out-of-scope quarantined or dropped by policy; never inventoried (§9) | `imports.observation` | `test_out_of_scope_is_quarantined_not_inventoried`, `test_drop_policy_keeps_only_counts` | verified |
| R-ING-05 | Malformed, oversized and non-regular files rejected without partial writes; bounded parsing (§10) | adapters, `_read_operator_file` | `test_malformed_file_rejected_atomically`, `test_size_limit_and_non_regular_files`, `test_entry_cap`, Hypothesis fuzz | verified |
| R-ING-06 | HAR adapter (§10 MVP) | `ingestion/har.py` | `tests/unit/test_adapters.py`, import tests | verified (synthetic fixtures only) |
| R-ING-07 | Generic JSON/CSV inventory adapter (§10 MVP) | `ingestion/inventory.py` | `test_inventory_adapters` | verified |
| R-ING-08 | OpenAPI JSON/YAML adapter with local-only `$ref`; declared operations kept apart from observations (§10 MVP, ADR-0011) | `ingestion/openapi.py`, `operation.declared_count`, evidence kind `api_definition` | `tests/unit/test_openapi_adapter.py` (OAI example documents, synthetic 3.0/3.1/2.0 fixtures validated by openapi-spec-validator, alias bombs, unsafe tags, ref cycles, remote refs, fuzz), `tests/integration/test_definition_imports.py`, `test_cli_openapi_and_burp_imports` | verified (OAI examples and synthetic fixtures) |
| R-ING-09 | Burp "Save items" XML adapter with XXE and entity expansion refused (§10 MVP) | `ingestion/burp.py` | `tests/unit/test_burp_adapter.py` (XXE, billion laughs, parameter entities, external DTD, fuzz), `test_burp_import_matches_the_har_it_was_made_from` | verified with genuine Burp Suite Community 2026.3.3 exports (`fixtures/genuine/`); other versions and Professional untested |
| R-ING-12 | nmap XML adapter: open services only, no fingerprints or script output, defusedxml (§10) | `ingestion/nmap.py` | `tests/unit/test_nmap_adapter.py` (genuine nmap 7.98 fixture, XXE, entity expansion, fuzz) | verified |
| R-DOM-01 | Network pack: interface subjects, typed predicates, unknown when unidentified, service version history (§14 Phase 8) | `packs/network-0.2.0.json`, migration 0007, ADR-0013 | `tests/integration/test_network.py` | verified (experimental pack) |
| R-ING-11 | Auto-import folder through the same pipeline; settle, dedupe, never modify files or follow symlinks | `application/watch.py`, `rtic watch` | `tests/integration/test_watch.py`, `test_cli_watch_once` | verified |
| R-ING-10 | Table-rebuild migrations keep data and constraints (ADR-0011) | `storage/migrate.py` (`-- rtic:foreign-keys-off`), `0006_definitions.sql` | `test_upgrade_rebuilds_tables_and_keeps_data_and_constraints`, `test_foreign_key_off_migration_is_checked_before_commit` | verified |
| R-EVD-05 | URL-valued headers (`Location`, `Content-Location`, `Referer`) have query values redacted (policy `redaction/2`) | `Redactor.url`, `URL_HEADERS` | Burp leak scan in `test_burp_import_matches_the_har_it_was_made_from` | verified |
| R-EVD-06 | HTTP headers pasted into free text are redacted as whole values, and redacting twice changes nothing (policy `redaction/3`) | `Redactor.scrub_unparsed` | `test_pasted_headers_in_free_text_leave_no_secret`, `test_redacting_twice_changes_nothing`, `test_header_scan_is_linear_on_hostile_input` | verified |
| R-INV-01 | Web identity: scheme/host/port/path/method/operation type; raw aliases; parameter = name + location (§7) | migration 0002 | import tests | verified |
| R-INV-02 | GraphQL operations distinguished on one path; unknown stays unknown (§7) | `ingestion/base.detect_graphql` | `test_graphql_operations_distinguished`, `test_graphql_detection` | verified |
| R-INV-03 | No automatic route-template merging (§7) | exact paths | by design | implemented |
| R-INV-04 | Typed relationships, bounded traversal; no arbitrary query language (§7) | `relationship`, `inventory.relationships` | `test_relationships_bounded` | verified |
| R-INV-05 | FTS over redacted text only; rebuildable; operator syntax neutralized (§10) | `search_index`, `inventory.search/rebuild_search_index` | `test_search_is_bounded_and_syntax_safe`, `test_reindex_rebuilds_same_rows` | verified |
| R-INV-06 | Cursor pagination, deterministic order, result budgets (§10) | `inventory.list_operations` | `test_pagination_cursor` | verified |
| R-OBL-01 | Versioned data-only control packs; immutable installed versions (§8, ADR-0009) | `methodology/packs.py`, `control_pack` | `tests/unit/test_packs.py`, `test_pack_versions_are_immutable_and_never_overwrite` | verified |
| R-OBL-02 | Applicability with rationale (applicable / N/A / unknown), deterministic (§5.4) | `packs.evaluate`, `generate_plan` | `test_predicates`, `test_plan_generation_is_explained_and_idempotent` | verified |
| R-OBL-03 | Five independent dimensions (§8) | migration 0003, `domain/obligations.py` | lifecycle tests | verified |
| R-OBL-04 | Transactional transitions; N/A reason; blocked blocker; completion only via attempt (§8) | `application/obligations.py`, DB CHECKs | `test_lifecycle_rules`, `test_db_invariants_hold_without_the_service` | verified |
| R-OBL-05 | Unique obligation identity (engagement, template version, subject, context); updates never overwrite (§8) | UNIQUE constraint | `test_plan_generation_is_explained_and_idempotent`, pack-version test | verified |
| R-OBL-06 | Immutable attempts with outcome, conditions, limitations, evidence; history retained (§8) | `attempt`, `obligation_event` | lifecycle and invariant tests | verified |
| R-OBL-07 | Plans only from approved, unexpired scope and allowed subjects (§9) | `generate_plan` | `test_plan_requires_authorizing_scope` | verified |
| R-OBL-08 | Role/test contexts without secrets (§7) | `assessment_context` | `test_role_contexts_multiply_obligations`, `test_context_description_is_scrubbed` | verified |
| R-OBL-09 | AI submissions remain proposals until a human accepts (§5.6, §10) | `submit_attempt_proposal`, `accept_attempt_proposal` | `test_agent_proposals_need_human_acceptance` | verified |
| R-COV-01 | Execution completion and evidence-reviewed coverage with visible denominators; unknown, N/A, blocked, stale and inconclusive shown separately; zero denominator → not available; no overall score (§8) | `obligations.coverage` | `test_spec_coverage_example`, `test_zero_denominator_is_not_available` | verified |
| R-FND-01 | Findings require supporting evidence and reviewer confirmation; drafts vs confirmed; contradicting evidence (§8, §12) | `create_finding`, `review_finding` | `test_finding_confirmation_requires_reviewed_evidence` | verified |
| R-MCP-01 | Frozen typed contract; small domain tool set; contracts documented before implementation (§11) | `docs/MCP.md`, `interfaces/mcp/server.py` | `test_tool_discovery_matches_frozen_contract` | verified |
| R-MCP-02 | stdio transport, protocol-clean stdout, logs to stderr (§11) | `server.serve` | stdio subprocess tests | verified |
| R-MCP-03 | Actor from trusted launch config only; agents only; no self-approval (§11) | `RticMCP.__init__` | `test_human_actor_refused`, `test_stdio_refuses_human_actor` | verified |
| R-MCP-04 | Reject unrecognized fields; strict validation; bounds; cursors; request IDs; safe structured errors (§11) | middleware, `_call`, `_bound` | `test_unknown_arguments_rejected`, `test_invalid_input_and_bounds`, read roundtrip | verified |
| R-MCP-05 | No SQL, shell, file, HTTP or execution tools (§11) | tool list | discovery test | verified |
| R-MCP-06 | Draft contributions attributable, idempotent, never auto-applied (§10, §11) | `proposals.py`, `submit_attempt_proposal` | `test_draft_tools_never_change_assessment_state` | verified |
| R-MCP-07 | Untrusted content labeled; prompt-injection boundary tested (§11) | `untrusted_content` flag, notices | draft and read tests | verified |
| R-MCP-08 | Engagement restriction and cross-engagement isolation via MCP (§9) | `allowed_engagements` | `test_not_found_and_engagement_restriction`, `test_draft_with_foreign_evidence_rejected` | verified |
| R-MCP-13 | Agent setup is opt-in, limited to named import folders and to the restricted engagements; scope drafting is atomic (ADR-0014) | `ServiceContext.importable`, `require_whole_workspace`, `scope.draft_rules` | `test_import_is_limited_to_the_operators_import_folders`, `test_engagement_restriction_covers_setup`, `test_failed_draft_scope_changes_nothing`, `test_draft_scope_applies_fields_to_an_existing_draft` | verified |
| R-MCP-14 | Agents receive the safety rules within 512 characters, instructions below client limits, concise lists, answers below 48,000 bytes and fixed-text prompts | `interfaces/mcp/server.py` | `tests/contract/test_mcp_usability.py` | verified |
| R-PACK-02 | A new pack version keeps planned and assessed work and names controls whose meaning changed; built-in references name their edition (ADR-0015) | `obligations.generate_plan`, `pack_clause` | `tests/integration/test_pack_upgrade.py` | verified |
| R-FND-02 | CVSS 3.1/4.0 scores are computed from a strictly parsed vector and match independent implementations; another severity needs a reason; only drafts can be edited, audited by field name | `domain/cvss.py`, `obligations.update_finding`, `finding-form.mjs` | `tests/unit/test_cvss.py`, `tests/integration/test_finding_rating.py`; browser: findings calculator | verified |
| R-ENT-01 | Services and directory objects get the same proposals, filters and import diffs as web operations (ADR-0014) | `proposals.py`, `inventory.py`, `history._entity_diff` | `tests/integration/test_subject_parity.py` | verified |
| R-MCP-09 | Restart persistence and independent processes share state (§11, §14 gate 4) | SQLite WAL | `test_stdio_roundtrip_restart_and_cross_process` | verified (SDK client) |
| R-MCP-10 | Resource representation of the engagement summary (§11) | `rtic://engagements/{id}/brief` | `test_resource_brief` | verified |
| R-MCP-11 | Actual third-party client verification (Claude Code, Codex CLI, Gemini CLI) (§11) | docs/integrations/mcp-clients.md | manual runs, 2026-11-29, results cross-checked in the DB | verified for Claude Code 2.1.332 and Codex CLI 0.166.0 (non-interactive mode); Gemini CLI and MCP Inspector not tested (not installed) |
| R-MCP-12 | Review-task leases (claim, release, status) (§11) | `application/tasks.py`, MCP v1.1 | `test_review_task_leases_and_import_diff_over_mcp`, `test_claim_release_and_holder_rules` | verified |
| R-HIST-01 | Asset and operation versions with observed state per import; history preserved (§7) | `history.record_versions`, `subject_version` | `test_first_import_creates_baseline_versions_without_changes` | verified |
| R-HIST-02 | Explainable diff from the previous snapshot (§5 step 8) | `history.import_diff`, `rtic import diff`, `get_import_diff` | `test_import_diff_is_explainable` | verified |
| R-HIST-03 | Material evidence marks only dependent conclusions stale, with a visible reason; prior conclusions preserved (§8, §14 gate 5) | `history.mark_stale`, ADR-0010 | `test_revised_fixture_flags_only_dependent_records` | verified |
| R-HIST-04 | Scope-version dependency (§8) | `history.mark_stale_for_scope` in `scope.approve` | `test_scope_change_marks_only_now_out_of_scope_subjects` | verified |
| R-HIST-05 | Review of false alarms in change detection; decisions preserved (§8) | `history.decide_change` | `test_false_alarm_dismissal_restores_freshness` | verified |
| R-HIST-06 | Retest is a new attempt, not a rewrite; retest record (§8) | `obligations._apply_attempt`, `_as_retest_if_stale` | `test_confirm_then_retest_is_a_new_attempt` | verified |
| R-HIST-07 | Concurrent claims produce one winner; bounded leases, expiry, explicit release (§12) | `tasks.claim` | `test_concurrent_process_claims_have_one_winner`, `test_concurrent_thread_claims_have_one_winner`, `test_expired_lease_can_be_taken_over` | verified |
| R-HIST-08 | Archive restores on a clean workspace including history; older archives accepted (§14 gate 5) | archive format v2 | `test_export_restore_roundtrip_is_identical`, `test_format_v1_archive_still_restores` | verified |
| R-CTX-01 | Bounded engagement brief for resumption (§5 north star, §10) | `application/briefing.py` | read roundtrip test | verified |
| R-EXP-01 | Versioned redacted engagement archive with manifest and hashes (§13) | `reporting/archive.py`, `portability.export_engagement` | `test_export_restore_roundtrip_is_identical` | verified |
| R-EXP-02 | Restore into an isolated workspace; same IDs, links, counts, hashes; FTS rebuilt (§13, §19) | `portability.restore_archive`, `verify_restore` | round-trip and CLI tests | verified |
| R-EXP-03 | Malformed or malicious archives rejected; no traversal; caps (§13) | `archive.read_archive` | `test_malicious_archives_rejected` | verified |
| R-EXP-04 | Collision handling explicit (§13) | `_restore_actors/_program/_packs` | `test_restore_remaps_existing_actor`, conflict assertions | verified |
| R-EXP-05 | Consistent SQLite backup and verified restore (§13) | `backup_workspace`, `restore_backup` | `test_backup_and_restore_backup` | verified |
| R-UI-01 | Local workbench over the same services, loopback-only, human actor only, no target actions (§12, ADR-0012) | `interfaces/web/`, `rtic ui` | `test_refuses_agents_and_non_loopback_addresses`, browser suite | verified |
| R-UI-02 | Session, CSRF, Origin and Host (DNS rebinding) protection; strict CSP; safe errors (§16) | `interfaces/web/server.py` | `tests/security/test_workbench_http.py` (16 tests) | verified |
| R-UI-03 | Inert rendering of imported and untrusted content (§10, §12) | DOM text APIs only; inert JSON viewer | browser: `<script>` and injection text stay literal; no browser dialogs fired | verified |
| R-UI-04 | Required views with real backend actions; no dummy controls or fabricated metrics (§12) | `static/js/views-*.mjs`, `inspector.mjs` | browser workflows verified against the API; `test_coverage_sets_match_counts` | verified for the views listed in docs/phases/phase-6.md; research notebook not built |
| R-UI-05 | Keyboard-only workflows, visible focus, labels, WCAG AA goals (§12) | shortcuts, palette, row navigation | browser keyboard test; axe-core 0 violations (dark and light) | verified (automated checks; no manual screen reader test yet) |
| R-UI-06 | Screenshots at 1440×900, 1280×720 and narrow; empty, loading, error, disconnected and restricted states (§12) | | browser suite (`tests/browser/artifacts/shots`) | verified |
| R-UI-07 | Directory objects in inventory, inspector, matrix, graph, diff and evidence views; unreported flags shown as unknown | `views-work.mjs`, `inspector.mjs`, `GET /e/{eid}/entities` | browser: directory objects; `test_directory_objects_are_listed_and_filtered` | verified |
| R-UI-08 | Character-key shortcuts can be turned off and the choice persists (WCAG 2.1.4) | `app.mjs` | browser: single-key shortcuts | verified |
| R-UI-09 | Coverage map by control and asset plus burn-up: one state per obligation, parts add up, every number opens its records, no single score; the trend ends at the current numbers | `application/coverage_map.py`, `obligations.STATE_SQL`, `views-coverage.mjs`, `charts.mjs` | `tests/integration/test_coverage_map.py`; browser: coverage map | verified |
| R-REL-01 | Clean install from the packaged artifact (§14 Phase 7) | `scripts/install_check.sh` | INSTALL CHECK OK on 3.12, 3.13 and 3.14 from a fresh-clone wheel | verified |
| R-REL-02 | Lockfiles, dependency and vulnerability checks, SBOM, licence review (§15, §16) | `uv.lock`, `scripts/release_audit.sh`, docs/release/THIRD_PARTY.md | 0 known vulnerabilities; CycloneDX 1.6 SBOM | verified (2026-11-29 snapshot) |
| R-REL-03 | CI (§14 Phase 7) | `.github/workflows/ci.yml`, `scripts/ci.sh` | local `scripts/ci.sh` | verified on GitHub Actions (private repo) and locally |
| R-REL-04 | Reproducible, clearly labeled synthetic demo with one-command reset and isolated database (§12, §14) | `scripts/demo.sh`, `scripts/seed_demo.py` | two reset builds identical; unmarked directory refused | verified |
| R-REL-05 | Security review and release checklist (§14, §16) | docs/release/SECURITY_REVIEW.md, CHECKLIST.md | 3 issues found and fixed | verified (not independent); owner items open |
| R-REL-06 | Every project file is committed (no git-ignored source) | `.gitignore`, `test_no_project_file_is_git_ignored` | regression test | verified |
| R-EXP-06 | Markdown, CSV and JSON reports stating scope, sources, exclusions, unknowns, denominators, definitions, date and limitations; spreadsheet-safe CSV (§13) | `application/reports.py`, `reporting/render.py` | `tests/integration/test_reports.py`, `tests/unit/test_render.py` | verified (HTML report not started) |
