# Architecture

Modular monolith in a single Python package with one canonical SQLite database per workspace.
Every interface (CLI, MCP, later an optional HTTP/UI) calls the **same application services**.

```mermaid
flowchart TD
  H[Human operator] --> CLI[CLI: rtic]
  H --> UI[Loopback workbench: rtic ui, ADR-0012]
  A[Authorized MCP clients] --> MCP[MCP stdio server: Phase 4]
  CLI --> S[Application services]
  UI --> S
  MCP --> S
  F[Operator-selected local files] --> I[Ingestion adapters: Phase 2]
  I --> V[Validation and redaction]
  V --> S
  S --> P[Authorization: scope policy and permissions]
  S --> D[(SQLite: canonical state and audit events)]
  S --> E[Evidence store: metadata, optional protected blobs]
  D --> G[Rebuildable FTS and relationship views]
  S --> X[Exports and reports]
```

## Layers and dependency direction
```
interfaces/ (cli, mcp)  ──►  application/  ──►  domain/
                                   │          ──►  authorization/  ──► domain/
                                   └────────────►  storage/        ──► domain/
```
- **domain/** contains pure types, enums, ID generation and state-transition tables. It does no I/O.
- **authorization/** holds the deterministic scope normalization and classification (`scope_policy.py`) and
  the actor permission model (`permissions.py`). Both are pure functions over domain types.
- **storage/** handles connection configuration (`foreign_keys`, WAL, `busy_timeout`), forward-only SQL
  migrations with checksums, and the transaction helper.
- **application/** holds services. Each command (1) validates its input with Pydantic, (2) checks permissions
  for the actor, (3) checks engagement membership, (4) mutates inside one transaction with
  optimistic concurrency (`row_version`) and (5) appends an `audit_event`. Queries enforce
  engagement isolation and result bounds.
- **interfaces/** are thin adapters with no business rules. MCP stdout carries protocol only, and logs go to
  stderr.

## Trust boundaries (detail in THREAT_MODEL.md)
1. Imported artifacts → ingestion (untrusted bytes; parsing is size-capped and data-only).
2. MCP client → MCP server (untrusted requests; actor fixed by launch config, never by request body).
3. Workspace data on disk (protected by OS account permissions only, `0700` directories).

## Runtime properties
- No network code in the runtime. Tests enforce this with a socket guard.
- No background workers. Everything runs synchronously in the calling process.
- Concurrency comes from SQLite WAL plus `BEGIN IMMEDIATE` for writes and `busy_timeout`. Multiple
  processes (CLI plus several MCP clients) can share one database on **local** storage only (not network
  filesystems; see ADR-0002).

## Data location
`$RTIC_HOME` if set, otherwise `$XDG_DATA_HOME/rtic` (default `~/.local/share/rtic`). A workspace
is a directory containing `rtic.db` and `evidence/`. Directories are created with mode `0700`.
