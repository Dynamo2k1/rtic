# Phase 0: Research and decisions

**Status:** verified (2026-11-29). The gate is "architecture accepted with assumptions, non-goals, test plan
and traceability matrix".

## What was done
- Inspected the environment: Python 3.14.4, uv 0.12.5, Node 22.22.1, SQLite 3.46.1 with FTS5, 8 threads, 14 GB RAM.
  No `sqlite3` CLI (not needed).
- Owner decisions: name `rtic` in `~/tools/rtic`, Apache-2.0, local git commits with no pushing.
- Checked licenses and versions of the reference projects from their primary pages (docs/RESEARCH.md). The HAR 1.2 spec
  page could not be fetched (expired TLS certificate) and is recorded as unverified.
- Documents: AGENTS.md, PRODUCT.md (v0.1 scope and non-goals), ARCHITECTURE.md, THREAT_MODEL.md,
  DATA_MODEL.md, TESTING.md (test plan), REQUIREMENTS.md (traceability), ROADMAP.md, STATUS.md.
- ADRs 0001–0008: monolith, SQLite without an ORM, IDs, MCP over stdio, actor permissions, redaction by default,
  license, and no target actions.

## Assumptions
- Single OS user, local machine (THREAT_MODEL.md). CLI actor identity is trusted local configuration, not
  authentication.
- Storage is local (SQLite WAL is not supported on network filesystems).

## Unresolved
- HAR 1.2 spec text has to be re-verified from a reachable source before the Phase 2 adapter claims compatibility.
- OWASP WSTG/ASVS identifier licensing has to be checked before shipping control-pack mappings (Phase 3).
