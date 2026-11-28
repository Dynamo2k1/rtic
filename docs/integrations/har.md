# HAR import

`rtic import file <engagement> <file.har> [--dry-run] [--out-of-scope quarantine|drop]`

| Property | Value |
|---|---|
| Adapter | `har` v1 (`src/rtic/ingestion/har.py`) |
| Supported input | HAR JSON with `log.entries[]` (HAR 1.1/1.2 structure as exported by browsers and proxies) |
| Verified with | synthetic fixtures only (`fixtures/synthetic/web-a.har`). **No real-tool exports have been tested yet.** |
| Provenance kept | entry index, `startedDateTime`, SHA-256 of the canonical original entry, file SHA-256 and size, file basename, adapter version, scope version, redaction policy version |
| Limits | 64 MiB per file, 200,000 entries; request bodies above 1,000,000 characters are not parsed |
| Network | none. URLs are parsed as text, and redirects and links are never followed |

## What is stored
- **Inventory:** host asset → web-origin interface (`scheme://host:port`) → operation (`method` + exact normalized
  path, plus GraphQL type and name when present in the request) → parameter **names** by location (query, header,
  cookie, JSON body keys, form fields, GraphQL variables). Parameter values are never inventory.
- **Evidence:** one redacted `http_exchange` per accepted entry, holding the request line, redacted headers, the redacted
  request body (capped at 16 KiB) and the response status and headers. **Response bodies are not stored.** Only their size
  and SHA-256 are kept.
- **Source records:** one per entry, recording the status (`accepted`, `quarantined`, `rejected`), scope decision and
  matched rule IDs.

## Scope handling
Every entry URL is classified against the engagement's **approved** scope:
- `allow` → inventoried.
- `needs_review` → inventoried and flagged (for example ambiguous `%2e%2e` paths). Such entries are not eligible work until a human reviews them.
- `deny` → quarantined (a minimal source record with origin and reason, and no evidence or inventory), or with
  `--out-of-scope drop`, only counted.
- URLs that cannot be normalized (userinfo, alternate IP encodings) → quarantined as `unparseable`.

## Dedup and idempotency
Re-importing the same file is a no-op (idempotency key = `har:<sha256>`). Importing overlapping content in a new
batch creates new source records and evidence, so sources stay traceable, but no duplicate assets, interfaces,
operations, parameters or edges. `observation_count` increases.

## Known limitations
- The whole file is loaded in memory, bounded by the size cap.
- No route templating: `/users/1` and `/users/2` are separate operations. Merge proposals are planned (Phase 5).
- GraphQL detection is lexical (it parses the leading `query|mutation|subscription` keyword and name). Documents with
  only fragments, or with unnamed operations, keep `unknown`.
- Redaction is pattern- and name-based (ADR-0006) and can miss secrets with no recognizable shape.
- The HAR 1.2 specification page could not be re-verified (docs/RESEARCH.md).
