# Genuine tool exports (synthetic content)

Files written by real tools from **synthetic** traffic, so adapters are tested against the format the tool
actually emits (spec §10). No real targets, accounts or client data are involved.

## burp-community-2026.3.3/
- **Producer:** the official Burp Suite Community Edition v2026.3.3 jar, downloaded from portswigger.net and
  run on 2026-11-29 in an isolated virtual display with its own settings folder and a temporary in-memory
  project.
- **Traffic:** 9 requests sent with curl through Burp's proxy (127.0.0.1:18081) to a throwaway synthetic HTTP
  app on 127.0.0.1:18080. The requests carry the planted fake secrets (`RTICFAKE…`) that the leak tests look
  for. The app is not part of this repository; it returned fixed JSON, a 302 with a token in `Location`, a 404
  and a `Set-Cookie`.
- **Export:** Proxy → HTTP history → select all → *Save items*:
  - `save-items-base64.xml`: with *Base64-encode requests and responses* (Burp's default).
  - `save-items-plain.xml`: without base64. In this form Burp alters non-text bodies (the binary upload), so
    base64 is the recommended setting.
- **Only change:** `<time>` and `exportTime` were converted from the machine's local time zone to the
  equivalent UTC time, to avoid recording the producer's location. Everything else is byte-for-byte Burp
  output.
