# ADR-0006: Redaction by default; raw evidence retention opt-in and off

- **Status:** accepted (2026-11-28)

## Decision
- Imports redact before anything is persisted. This covers `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`
  and `X-API-Key` style headers; query and body fields matching a sensitive-name policy (`password`, `token`,
  `secret`, `api_key`, `session`, ...); bearer, JWT, AWS-key and private-key-shaped values; and email
  addresses (PII, configurable).
- Redacted values are replaced with `[REDACTED:<reason>]`, plus a keyed HMAC fingerprint so the same
  secret can be correlated across records without being revealed. The key is per-workspace, random, and
  stored in the workspace directory with mode `0600`.
- Evidence records store `original_sha256` (hash of the operator's source bytes) separately from
  `derived_sha256` (hash of the stored redacted representation).
- Raw retention is a per-engagement setting (`raw_retention=false` by default). Enabling it requires a human
  with `retention_admin`. Encrypted blob storage for raw content is **deferred**. Until it is
  implemented, raw retention cannot be enabled, and we do not ship a home-made crypto scheme.

## Consequences
The FTS index and MCP outputs only ever see redacted text. Tests scan every text column for planted
secrets after import.
