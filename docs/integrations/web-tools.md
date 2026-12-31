# ffuf, httpx and subfinder

```bash
rtic import file <engagement> ffuf.json       --format ffuf        # ffuf -of json -o ffuf.json
rtic import file <engagement> httpx.jsonl     --format httpx       # httpx -json -o httpx.jsonl
rtic import file <engagement> subdomains.jsonl --format subfinder  # subfinder -oJ -o subdomains.jsonl
```
`rtic watch` recognizes these files too. RTIC reads the saved file. It never runs these tools or contacts a host.

| | ffuf | httpx | subfinder |
|---|---|---|---|
| Becomes | an operation for each hit | an operation for each answer | a host, without ports or services |
| Kept as evidence | status, size, type, redirect | the same, title, server, technologies, addresses, CDN | addresses, sources |
| Never read | command line, headers, POST data, proxy, payloads, scraper results, local paths | raw requests and responses, headers, bodies, extracted text, screenshots, local paths | everything else |
| Time | when the file was saved | each probe | not stated by the tool |
| Versions | 1.0 to 2.3 | 1.1 to 1.13 | 2.5 to 2.17 |

**Tested with** synthetic files, and with one or two published sample lines of each tool. The version ranges come from
the tools' source code. Large genuine files have not been tested.

## Good to know
- **ffuf saves only what matched.** A path that is missing from the file was not necessarily tested.
- **A payload in the URL stays part of the URL**, with the usual redaction of query values. Payloads for headers or the
  body are not stored, and the import says so.
- **Virtual hosts:** a ffuf result whose Host header names another host than its URL is rejected, because its scope
  cannot be decided from the URL. Import such hosts as an [inventory list](inventory-format.md).
- **httpx with followed redirects** (`-fr`) reports the last answer under the first URL. RTIC records two operations: the
  first with its redirect, and the final one with the status and title. Scope is checked for both.
- **httpx probes without an answer** are counted, not imported.
- **A name from subfinder** may not exist, answer or belong to the client. Scope decides on each name, and a name never
  makes an earlier conclusion stale.
- An empty file is refused: it cannot show whether the tool found nothing or did not finish.
