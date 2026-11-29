# Phase 2b: OpenAPI and Burp XML adapters

Date: 2026-11-29. Spec §10 says an adapter counts as implemented only after testing with genuine format
fixtures and documented compatibility. This file records what that meant here and what it did not cover.

## Delivered
- `openapi` adapter: OpenAPI 3.0/3.1 and Swagger 2.0, JSON or YAML, local `$ref` only, and `--base-url` for
  relative servers (docs/integrations/openapi.md).
- `burp` adapter: Burp Suite *Save items* XML through defusedxml, streaming (docs/integrations/burp.md).
- Declared and observed are kept apart: `api_definition` evidence and `operation.declared_count` (ADR-0011).
- Migration 0006, with checked table rebuilds (`-- rtic:foreign-keys-off`, `PRAGMA foreign_key_check` before
  commit).
- Redaction policy `redaction/2`: URL-valued headers have query values redacted. Found because the Burp
  fixture's `Location: …?token=RTICFAKE…` reached the database under policy 1. HAR imports had the same gap for
  `Referer` and `Location` headers inside `headers[]`.
- CLI `rtic import file --format openapi|burp [--base-url]`, inventory column `declared`, and MCP contract v1.2
  (additive).

## Genuine-format evidence
| Adapter | Genuine input | Synthetic input | Independent check |
|---|---|---|---|
| OpenAPI | 5 OpenAPI Initiative example documents (CC BY 4.0, commit 43d21428): petstore 3.0, petstore-expanded 3.0, api-with-examples 3.0, petstore-with-external-docs 2.0, webhook-example 3.1. The tests assert every operation and parameter | `api-a.openapi.yaml` (3.0.3), `api-c.openapi.yaml` (3.1.0), `api-b.swagger.json` (2.0), `api-a-common.yaml` (external ref target) | All four synthetic files pass `openapi-spec-validator` 0.9.0, run in a scratch venv; it is not a dependency |
| Burp | **none available.** Burp was not installed, PortSwigger publishes no schema, and the owner's Burp data was deliberately not read | `web-a.burp.xml`, generated from the same synthetic traffic as `web-a.har` | Element names and the base64 option were cross-checked against xnLinkFinder (MIT), an independent consumer of Burp exports. The Burp and HAR imports of the same traffic give identical operations, parameters and scope decisions |

**Update (Phase 7):** Burp was later **verified** with genuine Burp Suite Community 2026.3.3 exports
(fixtures/genuine/). The inline DTD and the `<time>` format assumed by the synthetic fixture were correct.
**At the time of Phase 2b, Burp was "implemented, fixture-tested", not "verified".** Next step: one *Save items* export of
synthetic local traffic from a real Burp version, run through `--dry-run`, with the version and result recorded in
docs/integrations/burp.md.

## Hostile input (all refused cleanly, nothing written)
- YAML: an alias bomb (10⁹ expansion, refused by the node budget), a self-referencing alias (depth limit),
  `!!python/object/apply`, `!!python/name`, unknown tags, 5,000-level nesting, control characters (found by
  Hypothesis: the loader raised outside the error handler; fixed), and invalid UTF-8.
- JSON: 100,000-level nesting.
- `$ref`: self-referencing path items, two-step cycles, remote URL refs, and external file refs. The external file
  exists next to the fixture and is still not read.
- XML: external-entity XXE, internal entity expansion ("billion laughs"), external parameter entities, an
  external DTD (ignored, never fetched; the socket guard is active), wrong root, truncated documents and invalid
  base64.
- Fuzzing: random bytes and random OpenAPI-shaped documents for OpenAPI, and random bytes and random request and
  response payloads for Burp. Only `AdapterError` or valid observations come out.

## Upgrade safety
`test_upgrade_rebuilds_tables_and_keeps_data_and_constraints` builds a real schema-5 workspace (HAR import, plan,
attempt with evidence), then upgrades it. The rebuilt `parameter`, `evidence_artifact` and `attempt_evidence`
rows are identical. Foreign keys are on with 0 violations, and `integrity_check` is ok. The immutability trigger
and the location CHECK still fire. A deliberately broken rebuild migration is rolled back, and foreign keys are
re-enabled.

## Performance (docs/BENCHMARKS.md)
A 2.4 MB YAML definition with 5,000 operations takes 2.05 s to parse with libyaml (9.7 s with the pure-Python
loader, which was the first implementation) and 13.6 s to import. A 9.3 MB Burp export with 10,000 items takes
8.5 s. Peak RSS was 198 MB for three imports in one process.

## Gate evidence
- `uv run pytest -q`: 373 passed, in 15 of 16 full runs. One run had a single failure whose name was not captured. It was later identified as a test-selection bug (STATUS.md, "Flake resolved"). New tests: 31 OpenAPI unit, 16 Burp unit, 9 pipeline
  integration, 2 migration, 1 CLI end-to-end, 1 MCP contract, plus the archive round trip now including both new
  import kinds.
- `scripts/smoke.sh` imports both new formats and checks that declared-only operations exist.
- `ruff check`, `ruff format --check` and `mypy --strict` are clean.

## Known limitations
- No matching of path templates with concrete paths.
- No override for absolute servers.
- Reports and the brief do not yet distinguish declared-only operations.
- Burp's `<time>` is converted only when it is in UTC or GMT (the export uses the local time zone).
- Burp project files and scanner issue XML are not supported.
