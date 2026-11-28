# ADR-0007: License Apache-2.0

- **Status:** accepted (2026-11-28, owner decision)

## Decision
The project is licensed Apache-2.0, as the owner chose. Runtime dependencies must be compatible with permissive licenses:
pydantic (MIT), typer (MIT), mcp (MIT), PyYAML (MIT), defusedxml (PSF-2.0).

## Consequences
GPL projects in the research set (Faraday GPL-3.0, Dradis CE GPL-2.0, PortSwigger mcp-server GPL-3.0) are
studied for **concepts and file formats only**. No code is copied from them. Interoperability goes through
documented file formats.
