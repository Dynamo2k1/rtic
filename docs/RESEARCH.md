# Research log

Primary-source checks made on **2026-11-28** by reading public repository and release pages only.
No code was copied. Release dates appeared on the pages as day and month only, and the year is assumed
to be 2026 where the page gives none. Items marked *unverified* could not be confirmed from the
fetched page.

| Project | URL | License (SPDX) | Latest release seen | What we study | Decision |
|---|---|---|---|---|---|
| RedAmon | https://github.com/samugit83/redamon | MIT | v7.9.0 (19 Nov), README badge says 7.10.1 (inconsistent) | Security graph, project isolation, scope rules, snapshots | RTIC does **not** do autonomous exploitation (RedAmon does agentic exploitation). We focus on the assessment record and coverage semantics |
| pentest-mcp | https://github.com/lucianoengel/pentest-mcp | MIT | no releases | Passive capture of terminal output into engagement state; provenance | We take the idea of separating observation from interpretation. We do not capture terminals |
| DefectDojo | https://github.com/DefectDojo/django-DefectDojo | BSD-3-Clause | 3.5.300 (24 Nov) | Findings, deduplication, import conventions | Interoperate later by exporting findings in a DefectDojo-importable format. Do not duplicate vulnerability management |
| defectdojo-mcp | https://github.com/DefectDojo/defectdojo-mcp | BSD-3-Clause | v0.1.0 (11 Nov) | Read-only-by-default MCP with opt-in writes; uses MCP SDK 2.x and protocol 2026-07-28 | Matches our read/draft split |
| Faraday | https://github.com/infobyte/faraday | GPL-3.0 | v5.26.0 (27 Nov) | Workspaces, multi-user, scanner normalization | Concepts only (GPL, no code reuse) |
| Dradis CE | https://github.com/dradis/dradis-ce | GPL-2.0 | no releases listed | Methodology checklists, evidence-backed reporting | Concepts only (GPL) |
| PortSwigger mcp-server | https://github.com/PortSwigger/mcp-server | GPL-3.0 | no releases | Burp exposed over Streamable HTTP/SSE plus a stdio proxy. It includes active tools | We do **not** proxy it, because it exposes target actions. We import Burp-exported XML files instead |
| OWASP Amass | https://github.com/owasp-amass/amass | Apache-2.0 (README badge; LICENSE file not read) | v5.1.3 (25 Oct) | Structured asset output | Possible inventory import (Phase 8) |
| Katana | https://github.com/projectdiscovery/katana | MIT | v1.8.0 (05 Oct) | JSONL crawl output | Possible operation-inventory import after the MVP |
| Nuclei | https://github.com/projectdiscovery/nuclei | MIT | v3.11.1 (08 Aug) | JSONL results | Possible imported-result adapter after the MVP |
| MCP Python SDK | https://github.com/modelcontextprotocol/python-sdk | MIT | v2.3.0 (02 Oct) | Server and client API (`mcp.server.MCPServer`, `@mcp.tool()`, `mcp.Client`; `stdio_client` still exists) | Used (ADR-0004). The API is verified against the installed package before Phase 4 |
| MCP specification | https://modelcontextprotocol.io/specification | n/a | revision 2026-07-28 | Transports, security guidance | Target revision for Phase 4 |
| Burp "Save items" XML | https://portswigger.net/burp/documentation/desktop/tools/proxy/http-history and …/target/site-map (read 2026-11-29) | n/a | n/a | Export structure | PortSwigger's pages describe the UI but publish **no schema**. The element names (`url`, `request`, `response` with `base64`, `time`, `host`, `port`, `protocol`, `method`, `path`, `extension`, `status`, `responselength`, `mimetype`, `comment`) and the *Base64-encode* option were cross-checked in xnLinkFinder (https://github.com/xnl-h4ck3r/xnLinkFinder, MIT, `main` read 2026-11-29). No code was copied. **Confirmed 2026-11-29** with genuine exports from Burp Suite Community 2026.3.3 (official jar, isolated run): an inline DTD and a local-time-zone `<time>` (fixtures/genuine/) |
| OpenAPI example documents | https://github.com/OAI/learn.openapis.org (`examples/`, commit 43d21428) | CC-BY-4.0 | n/a | Genuine third-party definitions for adapter tests | Vendored unmodified in `fixtures/third-party/oai-examples` with attribution (NOTICE.md) |
| openapi-spec-validator | https://pypi.org/project/openapi-spec-validator/ | Apache-2.0 | 0.9.0 | Reference validation of our synthetic OpenAPI fixtures | Used once in a scratch environment. All four synthetic definitions validate. It is **not** a dependency |
| HAR 1.2 | http://www.softwareishard.com/blog/har-12-spec/ | n/a | n/a | `log.entries[].request/response` structure | **Unverified**: the page's TLS certificate had expired at fetch time. The adapter targets the commonly emitted structure and is tested against synthetic fixtures, and its limitations are documented. Re-verify from a reachable copy (W3C draft) before claiming broad compatibility |
| OWASP WSTG / ASVS, MITRE ATT&CK | (spec §3 links) | various (CC-BY-SA for OWASP docs) | not fetched | Control identifiers | We store identifiers only, never copied text. Re-check licenses before shipping any mapping text |

## Differentiation (verified by the above, not a claim of being first)
The existing tools cover scanning or exploitation (RedAmon), vulnerability management (DefectDojo, Faraday),
reporting (Dradis) or tool bridges (Burp MCP). RTIC's core is narrower: the relationship between **observed
asset state, assessment obligations, authorization, evidence, outcomes and change over time**, exposed
identically to humans and to any MCP client.
