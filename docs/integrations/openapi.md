# OpenAPI import

`rtic import file <engagement> <definition.yaml|.json> --format openapi [--base-url https://host/root] [--dry-run]`

An API definition **declares** operations. It is not evidence that they exist, are reachable or behave as
described. RTIC keeps declared operations apart from observed traffic:

- Each `(server, path, method)` becomes one source record and one `api_definition` evidence record.
- `operation.declared_count` counts definition entries and `observation_count` counts observed traffic. An
  operation that is only declared shows `seen 0` in `rtic inventory operations`.
- Declared parameters are inventoried like observed ones: names only, with locations `path`, `query`,
  `header`, `cookie`, `body_json` and `body_form`. They feed change detection, so a definition that adds a
  parameter to an already concluded operation makes that conclusion stale (ADR-0010).
- Definitions never contribute authentication patterns, response statuses or response media types to change
  detection. Those comparisons come only from observed exchanges.

| Property | Value |
|---|---|
| Adapter | `openapi` v1 (`src/rtic/ingestion/openapi.py`), optional dependency `rtic[openapi]` (PyYAML) |
| Supported input | OpenAPI 3.0.x and 3.1.x, and Swagger/OpenAPI 2.0, as JSON or YAML (one document) |
| Verified with | OpenAPI Initiative example documents (`fixtures/third-party/oai-examples`, CC BY 4.0), and synthetic fixtures `fixtures/synthetic/api-a.openapi.yaml` (3.0.3), `api-c.openapi.yaml` (3.1.0) and `api-b.swagger.json` (2.0). Every synthetic fixture passes `openapi-spec-validator` 0.9.0 |
| Provenance kept | file SHA-256 and name, `openapi`/`swagger` version, `info.title`, `info.version`, `operationId`, SHA-256 of the canonical operation object, server URL, base URL option |
| Limits | 64 MiB per file, 200,000 entries (operations × servers), 2,000,000 parsed nodes, depth 200, 10 servers per operation |
| Network | none. Server URLs and `$ref` targets are never fetched |

## Servers and `--base-url`
- OpenAPI 3: the most specific `servers` list applies (operation, then path item, then the document). Server
  variables take their `default`. A server whose variables have no default is skipped.
- Swagger 2.0: `schemes` × `host` + `basePath`.
- Relative server URLs, including the specification default `/`, a missing `host` and a missing `schemes`, need
  `--base-url`. The base URL is the **API root**, and relative servers resolve beneath it:
  `--base-url https://staging.example.test/root` with server `/v2` gives `https://staging.example.test/root/v2`.
- Absolute servers are used as written. If the definition names production hosts and you test a staging
  copy, the production hosts are classified against scope like any other URL and are usually quarantined. A
  server override is not implemented.
- The base URL is part of the import identity. The same file imported with a different base URL is a new
  batch, not a duplicate.
- A definition without any absolute server and without `--base-url` is refused with a message naming
  `--base-url`.

## What is stored
For each accepted declared operation, the evidence holds the format and version, API title and version,
`operationId`, `summary` (≤ 200 characters), tags, `deprecated`, server, path template, parameter names,
locations, `required` and types, request body field paths, request and response media types, response codes,
and the security requirement alternatives (scheme names and types, and whether anonymous access is declared).

**Not stored:** `description` texts, examples, defaults, enums and extension (`x-`) values. They often contain
sample credentials or free text, and none of them is needed to plan work. All stored strings are redacted again.

Security schemes of type `apiKey` are named inputs, so they become declared parameters (for example
`query api_key` or `header x-api-key`). `http`, `oauth2` and `openIdConnect` schemes appear only in the
evidence summary. Header parameters named `Accept`, `Content-Type` or `Authorization` are ignored, as the
OpenAPI specification requires.

## References
- Only local references (`#/...`, JSON Pointer with `~0`/`~1` and percent-decoding) are resolved, with cycle
  detection and at most 64 hops.
- References to other files (`./common.yaml#/...`) or URLs are **never** read. They are counted and reported as
  an import warning, and the affected parameters or bodies are missing from the inventory.
- Request body fields come from schema `properties`, with `allOf`, `oneOf` and `anyOf` merged and `items`
  shown as `[]`, to depth 4 and at most 200 fields. Form bodies keep only top-level fields.

## Safety
- PyYAML safe loading (libyaml's C parser when installed, pure Python otherwise; both are tested). No Python
  objects are constructed, and custom tags such as `!!python/object` are refused. Timestamps stay text.
- After parsing, the tree is copied into plain JSON types under a node budget. Alias expansion ("billion
  laughs") and self-referencing aliases are refused instead of exhausting memory.
- Deep nesting, invalid UTF-8, control characters and non-OpenAPI documents are refused with a fixed message.
  Nothing from a refused file is written.

## Known limitations
- Path templates (`/users/{id}`) and observed concrete paths (`/users/42`) are separate operations. There is no
  automatic matching yet.
- Webhooks and callbacks describe requests the API **sends**, so they are skipped with a warning. A document
  containing only webhooks is refused as having no operations.
- Multi-document YAML streams, external references and `$id`-based schema references are not supported.
- Large YAML files parse at roughly 1 MB/s with libyaml (2.4 MB in 2 s), and much more slowly without it.
  JSON is faster (docs/BENCHMARKS.md).
