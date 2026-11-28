# Phase 2: Evidence and web inventory

**Status:** gate verified (2026-11-29) for HAR and the JSON/CSV inventory. The OpenAPI and Burp XML adapters are
`not started` (Phase 2b).

## Exit gate (spec §14) and evidence
| Gate item | Evidence |
|---|---|
| Synthetic fixture imported twice without duplicate inventory | `test_reimport_is_idempotent_and_distinct_sources_traceable`: an identical file is a no-op (`duplicate_of`); the same content under a new key creates a new batch and source records but 0 new assets, interfaces, operations, parameters or edges |
| Preserved provenance | Same test: an operation lists 4 source records across 2 batches with adapter, file name, entry key and timestamp; aliases kept |
| No plaintext secrets in model-visible records | `test_no_plaintext_secrets_anywhere` scans **every text column of every table** (including FTS shadow tables) after HAR, JSON and CSV imports: 0 hits for planted `RTICFAKE` secrets (JWT, bearer, cookies, Set-Cookie, query `api_key`, JSON `password`, form `csrf_token`, AWS key in a custom header, emails, redirect token, userinfo URL) |
| Import preview | `test_dry_run_writes_nothing_and_matches_commit`: the dry run leaves all tables untouched and its summary equals the commit summary |
| Out-of-scope minimized | `test_out_of_scope_is_quarantined_not_inventoried`, `test_drop_policy_keeps_only_counts` |
| Safe parsing | malformed, non-UTF-8, oversized, non-regular and over-cap files rejected atomically; Hypothesis fuzzing of HAR entries (300 examples) |
| Isolation | `test_cross_engagement_record_access_denied` (record, graph, search, list) |
| Untrusted content | `test_prompt_injection_text_is_labeled_data`: stored inert, labeled, with no effect on state |

## Commands and results
```
uv run pytest -q              → 220 passed
uv run ruff check src tests scripts; uv run ruff format --check → clean
uv run mypy                   → Success (strict, 35 files)
```
Benchmark (docs/BENCHMARKS.md): 10,000-entry synthetic HAR in 9.6 s (~1,040 entries/s), 78 MB peak RSS.

## Notable decisions
- Bodies that fail to parse get name/value and XML-element redaction in addition to secret patterns. This was found by
  a test during this phase.
- No route templating (exact paths) and GraphQL unknowns stay unknown, following spec §7.
- Response bodies are never stored. Only size and hash are kept.

## Open items
- OpenAPI (local `$ref` only) and Burp XML (`defusedxml`) adapters: not started.
- Streaming JSON parsing for very large HAR files: not implemented (bounded by the size cap instead).
- Encrypted raw-evidence retention: not implemented, and the DB `CHECK` keeps `raw_retained = 0`.
