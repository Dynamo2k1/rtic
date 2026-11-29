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
| Verified with | synthetic fixture `fixtures/synthetic/web-a.burp.xml`, generated from the same traffic as `web-a.har`. The Burp and HAR imports produce identical operations, parameters and scope decisions (`test_burp_import_matches_the_har_it_was_made_from`) |
| **Not yet verified** | a file exported by a real Burp Suite installation. See "Format sources" below |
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

## Format sources (why this is labeled "not yet verified")
PortSwigger's documentation describes *Save items* but publishes no schema (docs/RESEARCH.md). The element
names and the base64 option were cross-checked against an independent open-source consumer of these files,
xnLinkFinder (MIT). It reads `url`, `request` and `response` with `base64` decoding and recommends the
*Base64-encode* option. Its tag list also names `time`, `host`, `port`, `protocol`, `method`, `path`,
`extension`, `status`, `responselength`, `mimetype` and `comment`.

The inline DTD in the synthetic fixture and the exact `<time>` format are assumptions. The parser therefore
tolerates both: it ignores DTD content and keeps any time text it cannot parse as written, without guessing.

To verify against a real Burp version, export a few items of **synthetic** traffic, for example from a local
test application, and run `rtic import file … --format burp --dry-run`. Then record the Burp version and the
result here. Never commit the export.

## Not supported
Burp project files (`.burp`), scanner issue exports (`<issues>` XML), Burp's REST API, and live history
ingestion through the Burp MCP server. The live connection is a separate post-MVP evaluation (spec §10).
