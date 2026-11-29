# Connecting MCP clients

RTIC's MCP server runs on stdio and **always** as an agent actor. Give each client its own actor name so
its contributions are attributable.

```bash
rtic mcp serve --actor agent:<client-name> [--workspace default] [--engagement eng_… ...]
```
The `rtic` command must be on the client's `PATH`. Otherwise use an absolute path such as
`/path/to/rtic/.venv/bin/rtic`, or `uv run --directory /path/to/rtic rtic …`. Set `RTIC_HOME` in the
server's `env` if the workspace is not in the default location.

## Claude Code: **verified** (2.1.332, 2026-11-29)
Tested non-interactively with a config file passed on the command line, so no client configuration was
modified:
```json
{"mcpServers": {"rtic": {"command": "/path/to/rtic/.venv/bin/rtic",
  "args": ["mcp", "serve", "--actor", "agent:claude-code"],
  "env": {"RTIC_HOME": "/path/to/rtic-home"}}}}
```
```bash
claude -p "…" --mcp-config rtic-mcp.json --strict-mcp-config --allowedTools "mcp__rtic"
```
For interactive use, put the same `mcpServers` object in a project-scoped `.mcp.json`. The interactive `/mcp`
view was not exercised. Only `-p` (print) mode was tested.

## Codex CLI: **verified** (0.166.0, 2026-11-29)
Tested with command-line overrides and `--ignore-user-config`, so `~/.codex/config.toml` was not read or changed:
```bash
codex exec --ephemeral --skip-git-repo-check --ignore-user-config -s read-only \
  -c 'mcp_servers.rtic.command="/path/to/rtic/.venv/bin/rtic"' \
  -c 'mcp_servers.rtic.args=["mcp","serve","--actor","agent:codex"]' \
  -c 'mcp_servers.rtic.env={RTIC_HOME="/path/to/rtic-home"}' "…"
```
The equivalent permanent configuration (not tested as a file) is:
```toml
[mcp_servers.rtic]
command = "rtic"
args = ["mcp", "serve", "--actor", "agent:codex"]
```

## What was verified (synthetic workspace only)
| Check | Claude Code | Codex CLI |
|---|---|---|
| Discovery | 21 tools visible | 21 tools visible |
| Read (`list_engagements`, `get_engagement_context`, `list_obligations`, `list_review_tasks`) | pass | pass |
| Draft write (`add_review_note` with `client_key`), attributed in the DB | pass (`agent:claude-code`) | pass (`agent:codex`) |
| Idempotent repeat (same `client_key` in a new process) | pass: same proposal id, `duplicate: true` | pass: same proposal id, `duplicate: true` |
| Error path: unknown id | `not_found` | `not_found` |
| Error path: unknown argument | `validation_failed` | `validation_failed` |
| Lease: claim and release | pass | pass |
| Restart persistence (new client process sees earlier state) | pass | pass |
| Cross-client | Codex saw Claude Code's release note. Claude Code's claim of a task Codex held returned `conflict` naming `agent:codex`, and the brief listed both clients' open proposals | |
| No authority gained | DB check: 0 obligation-state changes by agent actors. Only `proposal.review_note`, `task.claim` and `task.release` audit events | |

The model's own summaries were cross-checked against the database after each run. The test used
`fixtures/synthetic` data in a throwaway workspace. Cost: about USD 0.59 of Claude Code usage over three
short sessions, plus about 17k Codex tokens for the first Codex session.

## Other clients
Gemini CLI and the MCP Inspector were not available here. Any MCP client that supports stdio servers
should work, but none is labeled supported until it has been verified.

## What a client can and cannot do
It can read bounded, redacted context, submit proposals, and claim or release review tasks. It cannot approve
scope, accept results, triage changes, confirm findings, import or export, and nothing it does touches assessment
targets. A human handles proposals with `rtic proposal list|accept|reject` and
`rtic obligation accept-proposal`, and change records with `rtic change confirm|dismiss`.
