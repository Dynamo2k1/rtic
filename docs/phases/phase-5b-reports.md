# Phase 5b: Reports (Markdown, CSV, JSON)

**Status:** verified (2026-11-29). Spec §13 MVP outputs: Markdown, CSV (spreadsheet-safe), JSON, plus the
self-contained archive from Phase 4b.

## Slice
`reporting/render.py` (pure, safe rendering), `application/reports.py` (one consistent snapshot, export
controls), CLI `rtic report <eng> --format markdown|json|csv-obligations|csv-findings --output <file>`.

## Evidence
| Requirement (§13) | Evidence |
|---|---|
| States scope, evidence sources, exclusions, unknowns, coverage denominator, outcome definitions, date, limitations | `test_markdown_states_everything_required` |
| Distinguishes no issue observed, not assessed and inconclusive | `test_breakdown_keeps_categories_apart`; Markdown "Outcome breakdown" table; draft findings listed separately as "not findings until a human confirms them" |
| Spreadsheet-safe CSV (formula injection) | `test_formula_payloads_are_neutralized` (`=`, `+`, `-`, `@`, tab, CR, leading blanks), property tests `test_no_cell_can_start_a_formula` and `test_csv_round_trips_through_a_parser`, `test_csv_exports_are_spreadsheet_safe` (a `=HYPERLINK(…)` finding title is exported as text) |
| Safe rendering | `test_markdown_text_cannot_create_links_html_or_structure`, `test_code_span_holds_any_text`; imported values go in code spans; a hostile finding description stays inert |
| Restricted export | humans only (`export` permission), audited `report.write`, owner-only file mode, atomic write, refuses overwrite unless asked (`test_reports_are_human_only_audited_and_never_overwrite`) |
| No secrets | `test_reports_contain_no_plaintext_secrets` (Markdown, JSON, CSV) |
| Empty denominators | `test_empty_engagement_report_says_not_available` |

## Commands and results
```
uv run pytest -q   → 313 passed
scripts/smoke.sh   → SMOKE OK (writes a Markdown and a CSV report)
```

## Limitations
- GitHub-flavoured Markdown renderers auto-link bare `http://` URLs in free text (finding descriptions). Brackets,
  HTML and images are neutralized, so the visible text is always the URL itself, not a disguised link.
- The HTML report was added later (R-EXP-07, R-EXP-08 in REQUIREMENTS.md). PDF comes from printing it. DOCX is not
  implemented.
- The CSV apostrophe prefix changes the cell text, by design. Spreadsheet users see a leading `'` on
  values that started with `= + - @`.
- Test note: one full-suite run failed once and could not be reproduced in 11 further runs or by stress-running
  the property tests with 20,000 examples each. The likely cause, Hypothesis per-example deadlines on a loaded
  machine, is now disabled in `tests/conftest.py`. The cause is not confirmed.
