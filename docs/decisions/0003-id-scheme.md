# ADR-0003: Opaque prefixed, time-sortable IDs

- **Status:** accepted (2026-11-28)

## Decision
Every record ID is `<prefix>_<26 Crockford base32 chars>`. The body is a 48-bit millisecond timestamp
followed by 80 random bits from `secrets`, the same layout as ULID. Example: `eng_01JDX9W3K8Q4V7T2M5N6P8R0SA`.
The prefix shows the record type (`wsp`, `prg`, `eng`, `scv`, `scr`, `act`, `aud`, and later `ast`,
`ifc`, `op`, `prm`, `evd`, `obs`, `obl`, `att`, `fnd`, ...). It helps people and models read the ID but
carries no authority. Every lookup still checks type and membership.

## Why
IDs are stable across export and restore, sortable for deterministic pagination, need no dependency,
and do not leak counts the way autoincrement integers do.

## Consequences
IDs are generated in the application layer, never by SQLite. Content-addressed identities (for example
deduplication keys for imports) are separate columns and never reused as record IDs.
