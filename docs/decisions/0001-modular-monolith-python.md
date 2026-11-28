# ADR-0001: Modular monolith in Python

- **Status:** accepted (2026-11-28)

## Context
The spec requires a small, local-first product with CLI, MCP and an optional UI sharing one domain model.
The local environment has Python 3.14, uv and Node 22.

## Alternatives
1. Python modular monolith (pydantic, typer, official MCP SDK).
2. TypeScript/Node monolith (official TS MCP SDK; the UI shares a language).
3. Go or Rust single binary (fast startup, but a slower iteration speed and a weaker parser ecosystem for this work).

## Decision
Option 1. The package requires Python ≥3.12 and is developed on 3.14. The layers are `domain`,
`authorization`, `storage`, `application` and `interfaces`, with dependencies pointing inward.

## Consequences
- Parsing libraries (defusedxml, PyYAML) are mature. The MCP SDK is official.
- Cold start must be measured against the 2 s budget, which means lazy imports in the CLI.
- An optional UI (Phase 6) is a separate build artifact served by a thin HTTP adapter.
