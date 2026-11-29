# ADR-0011: Declared API operations, and table-rebuild migrations

- Status: accepted
- Date: 2026-11-29

## Context
The MVP adapters include OpenAPI (spec §10). A definition lists operations, parameters and security
requirements that may never have been observed. Treating them as observations would inflate observation counts
and blur the line between imported claims and seen behaviour. That line matters for honest coverage and for
change detection. Path parameters also needed a new parameter location, and the schema's CHECK constraints did
not allow one.

## Decision
1. **Declared, not observed.** Definition entries are stored as `api_definition` evidence. They increment
   `operation.declared_count`, never `observation_count`. They take part in planning, so declared attack surface
   gets obligations, and in parameter-based change detection. They never contribute authentication patterns,
   statuses or response media types (`observes_exchanges = False`).
2. **Minimized evidence.** Definition evidence keeps names, locations, types, media types, response codes and
   security scheme names. It never keeps descriptions, examples, defaults or extension values.
3. **`--base-url` is the API root** for relative servers, and it is part of the import identity. Absolute
   servers are not overridden, so scope classification sees exactly what the definition claims.
4. **Table rebuilds.** SQLite cannot alter a CHECK constraint. A migration whose first line is
   `-- rtic:foreign-keys-off` runs with foreign keys disabled, using SQLite's 12-step procedure (create the new
   table, copy, drop, rename, recreate triggers). It must pass `PRAGMA foreign_key_check` before its
   transaction commits, or it is rolled back. Foreign keys are re-enabled afterwards in every case. Migration
   0006 uses this to add the `path` location and the `api_definition` kind.
5. **Burp XML is a file import only**, through `defusedxml` with entities forbidden. Live Burp integration is
   out of scope (ADR-0008).

## Consequences
- Declared-only operations are visible in the inventory as `seen 0` / `declared ≥ 1`. Reports and the brief do
  not show the distinction yet; that is a follow-up.
- Templated and concrete paths remain separate operations until path matching is designed. This is documented
  as a limitation.
- Rebuild migrations are tested on a populated schema-5 workspace: data identical, foreign keys and triggers
  enforced, `integrity_check` ok.
- Redaction policy `redaction/2` also redacts query values in URL-valued headers. The Burp fixture exposed a
  token in a `Location` header that policy 1 missed.
