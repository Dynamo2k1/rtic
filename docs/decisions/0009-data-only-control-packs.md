# ADR-0009: Data-only, versioned control packs

- **Status:** accepted (2026-11-29); the rule about new pack versions is amended by ADR-0015

## Context
Spec §8 requires versioned control templates, applicability with rationale, and rule updates that never
silently overwrite existing obligations. Spec §2.8 forbids arbitrary plugin execution.

## Decision
- A pack is a JSON document (`schema_version: 1`) validated by `rtic.methodology.packs.PackSpec`
  (unknown keys are rejected). Built-in packs ship inside the package at
  `src/rtic/methodology/packs/<pack>-<version>.json`, so they are available in wheels. External packs are
  installed from a local file with `rtic pack install <file.json>`.
- Applicability uses a **fixed predicate vocabulary** (`method_in`, `protocol`, `graphql_operation_type`,
  `parameter_name_suffix`, `path_keyword`, `path_has_numeric_or_uuid_segment`, `has_parameter_location`,
  `all`, `any`), nesting at most 4 deep. The first matching rule wins, otherwise the default applies, and every
  result carries a `because` rationale.
- An installed `(pack_id, version)` is immutable (DB trigger). Reinstalling identical content is a no-op, and
  different content under the same version is refused.
- Obligation identity is `(engagement, template, subject, context)`. A new pack version has new templates,
  so it creates **new** obligations next to the old ones, and nothing is overwritten.
- Framework references (OWASP WSTG IDs) are identifiers only. A mapping never means "assessed".

## Consequences
Packs cannot express arbitrary logic. New predicates require a code change plus tests, which is deliberate.
The starter `web-api` pack is labeled `experimental`, and its WSTG identifiers need re-verification before a
stable release.
