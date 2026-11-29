# Phase 5: Historical intelligence

**Status:** gate verified (2026-11-29). Decisions: ADR-0010.

## Slice
Migration 0005 (`subject_version`, `change_record`, `review_task`, plus `subject_version_id` on obligations and
attempts), `application/history.py` (versions, material-change rules, staleness, triage, import diff),
`application/tasks.py` (leases), retest handling in `application/obligations.py`, scope-change dependencies in
`scope.approve`, CLI (`rtic import diff`, `rtic inventory versions`, `rtic change …`, `rtic task …`), MCP contract
v1.1 (+6 tools), archive format v2, and the `fixtures/synthetic/web-a-revised.har` fixture.

## Evidence
| Requirement | Evidence |
|---|---|
| Asset/operation versions per import; history preserved (§7) | `test_first_import_creates_baseline_versions_without_changes`; versions are immutable (trigger); `rtic inventory versions` |
| Explainable diff against the previous snapshot: new, changed, not re-observed (§5 step 8) | `test_import_diff_is_explainable`: new `GET /api/v2/items`; changed `/api/items` (material: `query:sort`, unauthenticated pattern), `/api/login` (material: `body_json:otp`), `/api/feedback` (status 201, **not** material); GetUser re-observed unchanged; not re-observed listed with the "absence is not removal" note; historical diff of batch 1 still answerable |
| **Gate: changed fixture flags only dependent records** (§14) | `test_revised_fixture_flags_only_dependent_records`: exactly the concluded obligations on `/api/items` and `/api/login` become stale. Those on feedback, GetUser and settings stay `current`/`accepted`. Outcome, review, execution and attempts of stale ones are unchanged. Stale accepted results leave current reviewed coverage |
| Visible staleness reason (§8) | change records carry reasons such as "new parameter query:sort" and "observed without authentication indicators (earlier: …)" |
| Review of false alarms; prior decisions kept (§8) | `test_false_alarm_dismissal_restores_freshness`: a note is required, agents are refused, freshness returns to current, the history shows current→stale→current, the triage task is closed, and the decision can be reconsidered |
| Retest is a new attempt, not a rewrite (§8) | `test_confirm_then_retest_is_a_new_attempt`: confirm → needs_retest; a new attempt is auto-marked retest, the old attempt is kept, freshness retested, review reset, change resolved (final), new subject version recorded |
| Scope version dependency (§8) | `test_scope_change_marks_only_now_out_of_scope_subjects`: excluding `api.example.test` stales only its concluded obligations |
| Dry run previews staleness, writes nothing | `test_dry_run_previews_staleness_without_writing` |
| Databases migrated from schema 4 | `test_migrated_operations_without_versions_still_diff` |
| **Gate: concurrent claims produce one winner** (§12, §14) | `test_concurrent_thread_claims_have_one_winner` (12 threads), `test_concurrent_process_claims_have_one_winner` (8 OS processes, one `task.claim` success in the audit log) |
| Bounded leases, expiry, explicit release (§12) | `test_claim_release_and_holder_rules`, `test_expired_lease_can_be_taken_over`, `test_agents_cannot_create_or_close_tasks` |
| MCP `claim_review_task`, `release_review_task`, `get_task_status` (§11) | `test_review_task_leases_and_import_diff_over_mcp`, contract discovery test (21 tools) |
| Archive restores on a clean workspace, including history (§14 phase 5) | `test_export_restore_roundtrip_is_identical` now covers versions, change records and a claimed task; `test_format_v1_archive_still_restores` |

## Commands and results
```
uv run pytest -q                     → 301 passed
uv run ruff check src tests scripts  → clean
uv run mypy src                      → clean (strict)
scripts/smoke.sh                     → SMOKE OK (revised import, diff, dismissal, one-winner claim)
scripts/bench_import.py              → 10,000 HAR entries in 9.66 s, 80 MB peak RSS (was 9.5 s)
```

## Limitations
- Change detection compares observed metadata only (names, patterns, media types). It cannot see behaviour
  changes behind an unchanged request shape.
- Leases depend on the local clock of each process sharing the database.
- Workbench "timeline and diff" views belong to Phase 6.
