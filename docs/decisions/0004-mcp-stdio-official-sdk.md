# ADR-0004: MCP over stdio with the official Python SDK

- **Status:** accepted (2026-11-28). The exact contracts are frozen in `docs/MCP.md` during Phase 4.

## Context
The official `mcp` Python SDK is at v2.3.0 (MIT), and the current protocol revision is 2026-07-28. Research
notes are in RESEARCH.md. The spec requires stdio first, protocol-clean stdout and no listener.

## Decision
- `rtic mcp serve --engagement-scope ... --actor agent:<client>` runs the stdio server. It is an optional
  extra (`rtic[mcp]`), so the core installs without it.
- The actor identity comes from the launch arguments or local config, which the operator controls. Request bodies
  cannot change the actor.
- Tools are a small set of typed domain operations: read, draft and coordination. No administrative tools.
- Streamable HTTP is deferred until there is a demonstrated need (it would be loopback-only and authenticated).

## Consequences
SDK 2.x renamed `FastMCP` to `MCPServer`. Before writing Phase 4 we inspect the installed SDK, not the docs from memory.
