# Threat model (v0.1, local single-user)

**Assets to protect:** scope and authorization records, evidence (which may contain client
secrets and PII), assessment conclusions and their integrity, and the separation between engagements.

**Assumption:** a single OS user on a local machine. RTIC **cannot** isolate itself from malicious
processes running as the same OS user. Such a process can read or modify the database directly.
Integrity guarantees are workflow-level (append-only audit and supersession), not tamper-proof.

## Trust boundaries
```mermaid
flowchart LR
  subgraph Untrusted
    ART[Imported artifact]
    AIC[MCP client / model]
    BRW[Browser content inside evidence]
  end
  subgraph RTIC process
    ING[Ingestion: parse, cap, redact]
    MCP[MCP server: schema validation, fixed actor]
    SVC[Application services: permissions and membership]
    POL[Scope policy]
  end
  DB[(SQLite + evidence dir 0700)]
  ART --> ING --> SVC
  AIC --> MCP --> SVC
  SVC --> POL
  SVC --> DB
```

## Actors and abuse cases
| # | Actor / source | Abuse case | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Local operator (honest, error-prone) | Approves a wrong scope; imports a client capture into the wrong engagement | Explicit engagement IDs; dry-run preview; versioned scope with diff; audit log | Human error remains possible |
| T2 | Untrusted imported artifact | XXE, billion laughs, zip slip, huge files, malformed JSON, embedded HTML/JS, remote `$ref` | `defusedxml` with entities and external references forbidden (Burp XML); PyYAML safe loading plus a 2M-node budget and depth limit after parsing (alias bombs and self-referencing aliases refused); size caps; no archive extraction in v0.1 imports; local-only `$ref` with cycle limits, file and URL refs never read; definition descriptions and examples not stored; content stored inert; no fetching. All covered by hostile-input tests and fuzzing | Parser bugs in dependencies (expat, libyaml) |
| T3 | Malicious or compromised AI client | Self-approves scope, marks work complete, reads another engagement, exfiltrates secrets, injects instructions | Agent actors have no approve, review or export permissions (enforced in services); explicit engagement IDs with membership checks; redacted bounded outputs; drafts stay drafts; strict schemas | A client can still write misleading *drafts*, which are labeled `ai_suggestion` until reviewed |
| T3b | AI client in setup mode (`--allow-setup`) | Imports a private file and reads it back as evidence; drops an expiry or exclusion from a scope draft; changes other engagements | Imports only inside operator-named `--import-root` folders after resolving symlinks, with one uniform refusal; atomic scope drafts; approval bound to the exact draft; `--engagement` also blocks workspace-level changes | An agent can read any importable file inside an allowed folder, so name a dedicated folder |
| T4 | Prompt injection inside evidence | Captured text tells the model to call tools or reveal data | Imported text is always returned as labeled untrusted data in structured fields, never as instructions; permissions do not depend on model behaviour | Models may still be misled; the damage is bounded by T3 mitigations |
| T5 | Accidental cross-engagement access | A bug links records across engagements | Composite foreign keys carry `engagement_id`; service-level membership checks; isolation tests | |
| T6 | Untrusted adapter or domain pack | A pack ships code | Packs are data-only (YAML/JSON validated by schema); no plugin code execution | |
| T7 | Stolen local files / laptop | DB and evidence read offline | Redaction-by-default keeps secrets out of the DB; raw retention is off by default; directories are `0700`; full-disk encryption recommended in docs | Redaction is pattern-based and may miss data |
| T8 | Malicious browser content; other local web pages | Stored XSS from evidence; CSRF or DNS rebinding against the loopback workbench | All data rendered with DOM text APIs (never `innerHTML`); strict CSP without `unsafe-inline`; no external loads; loopback-only bind; launch token exchanged for an `HttpOnly; SameSite=Strict` cookie; Host allowlist (rebinding); writes need Origin, JSON content type and a CSRF header; tests in `tests/security/test_workbench_http.py` and `tests/browser/` (ADR-0012) | Same-user processes can read the launch token from the terminal; browser bugs |
| T9 | Compromised dependencies | Malicious package update | Small dependency set; `uv.lock` pinning; SBOM and audit in Phase 7 | |

## Explicit limitations
- Scope classification tells you whether proposed work is in scope. It **cannot** stop external tools the
  operator runs, and RTIC makes no claim to enforce scope globally.
- A hash checks integrity, not authenticity.
- Redaction is policy- and pattern-based. It reduces exposure but does not guarantee it.
