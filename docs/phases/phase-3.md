# Phase 3: Obligations and findings

**Status:** gate verified (2026-11-29).

## Exit gate (spec §14) and evidence
| Gate item | Evidence |
|---|---|
| Fixture-based denominator test | `test_spec_coverage_example` builds the spec §8 case through the real services: 100 applicable, 60 completed, 45 current + accepted + conclusive + evidence-backed, 20 unknown → **60.0% execution completion, 45.0% evidence-reviewed, 20 unknown**, reported separately with no overall score. Marking 3 accepted results stale drops reviewed coverage to 42 while execution stays 60 |
| Zero denominator | `test_zero_denominator_is_not_available` returns `not available`, never 100% |
| Lifecycle tests | `test_lifecycle_rules`: completion only via an attempt; blocked needs a blocker; reopening needs a reason and clears the outcome but keeps attempts; optimistic concurrency |
| Blocked, unknown and negative outcomes retained | lifecycle test: `no_issue_observed` and `inconclusive` attempts both kept; coverage counts blocked, cancelled and unknown |
| Unreviewed claims not treated as verified | coverage excludes unreviewed, inconclusive and evidence-less results; an agent's proposed attempt changes nothing until a human accepts it; a new attempt resets review; finding confirmation needs evidence plus an accepted `issue_observed` deciding attempt |
| Invariants without the service | `test_db_invariants_hold_without_the_service`: CHECK constraints and immutable attempts and history enforced by SQLite |
| N/A needs a reason and review | `test_not_applicable_requires_reason_and_blocks_attempts` |
| Rule updates never overwrite | `test_pack_versions_are_immutable_and_never_overwrite` |

## Commands and results
```
uv run pytest -q   → 261 passed
ruff check, ruff format --check, mypy --strict → clean
```

## Design notes
- `web-api@0.1.0` is an **experimental** pack with 8 control-level objectives. Applicability is heuristic and
  explained, and most defaults are `unknown` rather than guessed.
- Operations whose current scope decision is not `allow` (including `needs_review`) are excluded from plans,
  with counts.
- Assessment contexts are role labels and assumptions. Descriptions are scrubbed for secrets.

## Open items
- Freshness changes (stale or needs_retest from new imports) belong to Phase 5. The column and the coverage semantics exist now.
- Severity is free-form (`severity_basis`). Use a maintained CVSS calculator if scoring is added (spec §13).
