# Connecting MCP clients

RTIC's MCP server runs on stdio and **always** as an agent actor. Give each client its own actor name so
its contributions are attributable.

```bash
rtic mcp serve --actor agent:<client-name> [--workspace default] [--engagement eng_… ...]
```
The `rtic` command must be on the client's `PATH`, or else use `uv run --directory /path/to/rtic rtic …`.

## Claude Code (2.1.332 installed here, **not yet verified**)
Project-scoped `.mcp.json` (keeps your user config untouched):
```json
{"mcpServers": {"rtic": {"command": "rtic", "args": ["mcp", "serve", "--actor", "agent:claude-code"]}}}
```
Verification steps to record in docs/MCP.md once run: `/mcp` shows `rtic` connected with 15 tools;
`list_engagements` works; `propose_observation` returns `status: open`; an unknown argument returns
`validation_failed`; after restarting Claude Code the proposal is still listed by `rtic proposal list`.

## Codex CLI (0.166.0 installed here, **not yet verified**)
`~/.codex/config.toml`:
```toml
[mcp_servers.rtic]
command = "rtic"
args = ["mcp", "serve", "--actor", "agent:codex"]
```

## Other clients
Gemini CLI and the MCP Inspector were not available here. Any MCP client that supports stdio servers
should work, but none is labeled supported until it has been verified.

## What a client can and cannot do
It can read bounded, redacted context and submit proposals. It cannot approve scope, accept results,
confirm findings, import or export, and nothing it does touches assessment targets. A human handles
proposals with `rtic proposal list|accept|reject` and `rtic obligation accept-proposal`.
