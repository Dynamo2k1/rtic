# Burp Suite XML import

`rtic import file <engagement> <export.xml> --format burp [--dry-run] [--out-of-scope quarantine|drop]`

Import the file that Burp Suite writes with **Save items**: select items in Proxy → HTTP history or Target →
Site map, right-click, choose *Save items*, and keep *Base64-encode requests and responses* enabled. RTIC reads
the file. It does not connect to Burp, its REST API or the PortSwigger MCP server, and it can never replay a
request (ADR-0008).

| Property | Value |
|---|---|
| Adapter | `burp` v1 (`src/rtic/ingestion/burp.py`), optional dependency `rtic[burp]` (defusedxml) |
| Supported input | `<items>` root with `<item>` children holding `url`, `method`, `request` and `response` (base64 or plain), plus optional `time`, `host`, `port`, `protocol`, `path`, `status` and `mimetype` |
| Verified with | **genuine exports from Burp Suite Community Edition 2026.3.3** (`fixtures/genuine/burp-community-2026.3.3/`, base64 and plain, 9 items of synthetic traffic). All 9 are accepted, parameters, GraphQL, redirect and status are extracted, and the leak scan is clean (`test_genuine_burp_community_exports`, `test_genuine_burp_export_imports_without_leaks`). There is also the synthetic fixture `fixtures/synthetic/web-a.burp.xml`, whose Burp and HAR imports match exactly. Burp Suite Professional and other versions are not tested; the export feature and format are expected to be the same, but that is unverified |
| Provenance kept | item index, `time` (converted to ISO 8601 when it is in UTC), SHA-256 over the item fields and the request and response bytes, file SHA-256 and name |
| Limits | 64 MiB per file, 200,000 items, 1,000 headers per message; request bodies above 1,000,000 characters are not parsed |
| Network | none. External DTDs are not loaded, and links and redirects are never followed |

## What is stored
The same as for HAR (docs/integrations/har.md). The inventory gets the host, origin, operation and parameter
names. The evidence gets the redacted request line, headers and body (≤ 16 KiB) and the response status and
headers. **Response bodies are never stored:** only their size and SHA-256 are kept.

- The URL comes from `<url>`. The method comes from `<method>`, or else from the request line.
- The status comes from the response status line, or else from `<status>`. Media types come from the
  `Content-Type` headers. Burp's own `<mimetype>` classification (`JSON`, `HTML`) is ignored.
- Requests and responses are real exchanges, so authentication patterns, statuses and response media types take
  part in change detection, as they do for HAR.
- `<comment>` (operator notes in Burp) is **not imported**. Notes can hold anything, including secrets.
- URL-valued headers (`Location`, `Content-Location`, `Referer`) have their query values redacted (redaction
  policy `redaction/2`).

## Safety
- Parsed with `defusedxml` in streaming mode. **Entity declarations are refused**, which blocks XXE and entity
  expansion, and so are external references. An internal DTD without entities is accepted.
- Items that cannot be used are rejected with a fixed reason and counted in the summary, never silently
  dropped: an invalid base64 request, a missing or relative URL, an invalid method.
- A request body that is not UTF-8 (an upload, for example) is hashed but not parsed, and a warning is
  recorded.

## Format, as confirmed by a genuine export (2026-11-29)
PortSwigger's documentation describes *Save items* but publishes no schema (docs/RESEARCH.md). The structure
was first cross-checked against xnLinkFinder (MIT), then confirmed with Burp Suite Community 2026.3.3 itself:
- **Header:** `<?xml version="1.0"?>`, an **inline DTD** (`<!DOCTYPE items [...]>`, no entities), and
  `<items burpVersion="2026.3.3" exportTime="…">`.
- **Item children, in order:** `time, url, host (ip attribute), port, protocol, method, path, extension, request
  (base64 attribute), status, responselength, mimetype, response (base64 attribute), comment`. `url`, `method`,
  `path`, `request` and `response` are CDATA.
- **`<time>`:** for example `Sun Nov 29 07:16:19 UTC 2026`, in the **exporting machine's local time zone**. UTC
  and GMT are converted to ISO 8601; other zones (such as `PKT`) are kept as written, never guessed.
- **Base64 option:** the *Save items* file dialog has a "Base64-encode requests and responses" checkbox, checked
  by default. Without it, requests and responses are raw text in CDATA, and Burp alters binary bodies.
- **`<mimetype>`:** Burp's own classification (`JSON`, `text`, or empty), not a Content-Type. It is ignored.

To check another Burp version, export a few items of **synthetic** traffic, for example from a local test
application, and run `rtic import file … --format burp --dry-run`. Then record the version here. Never commit
an export of real traffic.

## Not supported
Burp project files (`.burp`), scanner issue exports (`<issues>` XML), Burp's REST API, and live history
ingestion through the Burp MCP server. The live connection is a separate post-MVP evaluation (spec §10).
