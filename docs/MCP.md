# MCP interface: contract v1.5

**Status:** frozen for v0.1 (2026-11-29). The contract changes only through a new contract version noted here.
**v1.1** (Phase 5, additive): `get_import_diff`, `list_changes`, `list_review_tasks`, `get_task_status`,
`claim_review_task` and `release_review_task`. Nothing from v1 changed.
**v1.2** (API definitions, additive, no new tools): `list_operations` items carry `declared_count` next to
`observation_count`. Parameter locations may be `path`, and evidence kinds may be `api_definition`, a declared
operation rather than an observed exchange (ADR-0011). `get_relationships` results carry node `labels`, and
evidence records from `get_record` carry `subjects`, `attempts` and `findings` (Phase 6). Real clients were
verified against v1.1. The v1.2 additions are covered by the SDK contract tests only.
**v1.3** (additive): opt-in setup tools (below).
**v1.4**: `propose_obligation` takes `subject_id` (operation, interface or entity); `operation_id` stays as its
older name. `get_import_diff` reports `entities`. `draft_scope` saves everything or nothing, and its
`next_step` is the exact approval command. `import_file` now needs `--import-root`. Workspace-level setup tools
are not available together with `--engagement`.
**v1.5**: `list_obligations` is concise by default (fields that decide the next step, empty values left out;
`detail="full"` returns every column) and filters by `state` and `asset_id`. `get_coverage(by_control=true)` adds
state counts per control; `get_coverage(checklist="wstg")` reads the plan as a framework checklist. Answers stay below 48,000 bytes; a longer single record is shortened, marked with
`shortened`. `submit_attempt_record` takes `evidence` with roles and exact quotes, and `not_tried`; its answer lists
`warnings`. `get_engagement_context` starts with accepted results and ends with `next_steps`. `check_record` was added. Four prompts were added. Server instructions put the safety rules first and stay below the length at
which clients cut them.
Server: `rtic mcp serve`, with transport **stdio only**, protocol revision 2026-07-28 via the official Python SDK
`mcp` 2.3.0 (ADR-0004).

## Trust model
- The **actor is fixed at launch** (`--actor agent:<client>`), and the server refuses `human:` actors. Nothing in a
  request can change the actor or its permissions, which are the agent permissions of ADR-0005: view, draft and claim.
- Optional `--engagement <id>` flags restrict the server to those engagements. Others behave as not found.
- Review-task claims are coordination only: holding a task grants no permission. Only humans triage
  change records, close tasks or accept retests.
- There is no administrative capability: no scope approval, review, evidence raw access, retention, export,
  import or deletion. There is also no SQL, shell, file, HTTP or generic execution tool.
- Every call opens its own short transaction-scoped connection. Writes are attributed to the actor and
  audited, and denials are audited too.
- Imported content is **untrusted data**. Responses that carry it include `"untrusted_content": true` and a
  notice. Permissions are enforced in services, never by instructions to the model.

## Common conventions
- Every request names `engagement_id` explicitly (except `list_engagements`).
- **Unknown arguments are rejected** (`validation_failed`) for every tool. The SDK would otherwise drop them silently.
- Responses are `{"request_id": "req_…", "result": …}`. List results have `items`, `next_cursor` and `limit`.
- Bounds: `limit` ≤ 100 (default 25), graph depth ≤ 2, query and text arguments ≤ 4,000 characters, and a
  serialized response ≤ 48,000 bytes. Larger lists are truncated with `"truncated": true` and a `next_cursor`;
  a larger single record has long texts and lists cut, with `"shortened": true`.
- Errors: the tool result has `isError: true` and its text is the JSON `{"code", "message", "request_id"}`. Codes:
  `validation_failed`, `not_found`, `permission_denied`, `conflict`, `invalid_transition`, `workspace_error`,
  `internal_error`. Messages never include secrets or raw imported content.
- Draft tools accept an optional `client_key` (≤ 100 chars). Repeating a call with the same key returns the
  original record instead of creating a duplicate.

## Tools
| Tool | Class | Arguments | Result |
|---|---|---|---|
| `list_engagements` | read | (none) | `[{id, name, status, objective, active_scope_version}]` |
| `get_engagement_context` | read | `engagement_id` | Bounded brief: engagement, active scope summary, latest imports, coverage, unresolved review items, blocked and stale work, quarantine counts, open proposals, with source IDs |
| `check_record` | read | `engagement_id` | What to settle before reporting: `items` (level `fix` or `open`, count, first IDs), and the checks that `passed` or were `skipped` with a reason. Clean checks say nothing about the security of the target |
| `get_scope` | read | `engagement_id`, `version`=`active` (`active`, `draft`, number or id) | Scope version with rules |
| `classify_scope` | read | `engagement_id`, `target`, `activity`?, `asset_id`=false | allow / deny / needs_review decision with rule IDs and reasons |
| `search_records` | read | `engagement_id`, `query`, `limit` | FTS hits over redacted text |
| `list_operations` | read | `engagement_id`, `host`?, `method`?, `cursor`?, `limit` | Operation inventory page |
| `get_record` | read | `engagement_id`, `record_id` | Any record (asset, interface, operation, parameter, evidence, source, batch, obligation, finding) with provenance |
| `get_relationships` | read | `engagement_id`, `record_id`, `depth`=1, `limit` | Bounded typed edges |
| `get_coverage` | read | `engagement_id`, `pack`?, `context`?, `by_control`=false, `checklist`? (`wstg`, `asvs`, `api-top-10`) | Coverage with denominators and definitions; optionally state counts per control, or a framework item by item with the items no check refers to |
| `list_obligations` | read | `engagement_id`, `state`?, `applicability`?, `execution`?, `outcome`?, `review`?, `freshness`?, `control_id`?, `subject_id`?, `asset_id`?, `cursor`?, `limit`, `detail`=`concise` | Obligation page |
| `list_scanner_results` | read | `engagement_id`, `status`=new, `severity`?, `in_latest_import`?, `cursor`?, `limit` | What scanners reported (untrusted), most severe first; claims, not findings |
| `get_history` | read | `engagement_id`, `subject_id`?, `after_seq`=0, `limit` | Audit events (and obligation dimension history when `subject_id` is an obligation) |
| `propose_observation` | draft | `engagement_id`, `subject_id`, `statement`, `confidence` (low, medium, high), `evidence_ids`=[], `client_key`? | Proposal record (`status: open`, `source: ai_suggestion`) |
| `propose_obligation` | draft | `engagement_id`, `subject_id` (or `operation_id`), `control_id`, `context`=`default`, `rationale`, `pack`?, `client_key`? | Proposal record. A human must accept it before an obligation exists |
| `add_review_note` | draft | `engagement_id`, `subject_id`, `note`, `client_key`? | Note record |
| `get_import_diff` | read (v1.1) | `engagement_id`, `batch_id`? (default latest), `limit`=50 | New, changed (with material-change reasons), re-observed and not re-observed operations, new parameters, assets and interfaces, change records created by the import, definitions |
| `list_changes` | read (v1.1) | `engagement_id`, `status`? (open, confirmed, dismissed, resolved), `obligation_id`?, `cursor`?, `limit` | Change records: cause, reason, freshness before, triage decision |
| `list_review_tasks` | read (v1.1) | `engagement_id`, `status`? (`available`, open, claimed, done, cancelled), `kind`?, `cursor`?, `limit` | Task page with holder, lease expiry and `effective_status` (`lease_expired` when the lease has run out). Notes may come from other clients, so responses are marked untrusted |
| `get_task_status` | read (v1.1) | `engagement_id`, `task_id` | One task |
| `claim_review_task` | coordination (v1.1) | `engagement_id`, `task_id`, `lease_seconds`=900 (60–7200) | Claimed task. Atomic: concurrent claims produce one winner, the others get `conflict`. The holder may renew, and an expired lease can be taken over |
| `release_review_task` | coordination (v1.1) | `engagement_id`, `task_id`, `note`="" | Task open again; holder only (`conflict` otherwise) |
| `submit_attempt_record` | draft | `engagement_id`, `obligation_id`, `outcome`, `summary`, `conditions`?, `limitations`?, `not_tried`?, `evidence`=[] (`evidence_id`, `role`: proof, baseline or context, `quote`), `evidence_ids`=[], `client_key`? | Proposed attempt with `warnings`. A quote that is not in the evidence is refused. It changes nothing until a human accepts it |

## Setup tools (v1.3, opt-in)
Registered only when the operator launches the server with `--allow-setup` (env `RTIC_MCP_ALLOW_SETUP=1`).
The agent then holds the `setup` and `import` permissions in addition to read/draft; nothing else can be granted
(`AGENT_GRANTABLE`). `--operator human:<name>` (default `$RTIC_ACTOR` or `human:<os user>`) names the human who
launched it: that human becomes the designated scope approver of engagements the agent creates.

`--import-root <folder>` (repeatable) names the folders `import_file` may read. Symlinks are resolved first, and
anything outside gets one uniform refusal, whether or not it exists. Without the flag, imports by an agent are
refused. With `--engagement`, the workspace-level tools `create_program`, `create_engagement` and `install_pack`
are not registered, and the services refuse them too.

| Tool | Kind | Arguments | Result |
|---|---|---|---|
| `create_program` | setup | `name`, `description`="" | Program |
| `create_engagement` | setup | `program` (id or name), `name`, `objective`, `owner`, `authorization_ref`, `starts_on`?, `ends_on`? | Engagement; the operator is its scope approver |
| `draft_scope` | setup | `engagement_id`, `rules` (1–200 of `{effect, value, kind?, ports?, schemes?, note?}`), `source_ref`?, `notes`?, `expires_at`? | Draft (created if missing) and `next_step`: a human approves |
| `import_file` | setup | `engagement_id`, `path`, `format`, `dry_run`=false, `base_url`? | Import summary (untrusted); needs an approved scope |
| `install_pack` | setup | `name` (`web-api`, `wstg`, `network`, `active-directory`, `cloud`) | Installed pack |
| `generate_plan` | setup | `engagement_id`, `pack`="web-api", `contexts`?, `dry_run`=false | Plan summary |

Still human-only with setup enabled: approving scope, designating approvers, accepting proposals, recording or
reviewing conclusions directly, confirming findings, export and raw evidence access
(`tests/contract/test_mcp_setup.py`).

## Prompts
`resume`, `plan_next`, `record_attempt` and `review_stale`, each with `engagement_id`. Some clients show them as
slash commands. They contain fixed text and the checked ID only, never imported content.

## Resources
- `rtic://engagements/{engagement_id}/brief`: the same brief as `get_engagement_context`, for clients that read
  resources. Critical data is always available through tools as well.

## Not in v1.1
- Streamable HTTP transport (it would be loopback-only and authenticated).
- Prompt templates.

## Client compatibility matrix
| Client | Version | Transport | Discovery | Read | Draft | Error path | Persistence across restart | Status |
|---|---|---|---|---|---|---|---|---|
| MCP Python SDK `Client`, in-process | 2.3.0 | memory | 21 tools (v1.1), annotations, schemas | pass | pass | pass (unknown args, bounds, not found, restriction) | n/a | **passed** (`tests/contract/test_mcp.py`) |
| MCP Python SDK `Client` → `rtic mcp serve` subprocess | 2.3.0 | stdio | pass | pass | pass (idempotent `client_key`) | pass | pass: restart, second client process, two concurrent servers | **passed** (`test_stdio_roundtrip_restart_and_cross_process`) |
| Claude Code | 2.1.332 | stdio (`-p` mode, `--mcp-config`) | 21 tools | pass | pass (idempotent `client_key`) | pass (`not_found`, unknown argument `validation_failed`, lease `conflict`) | pass: new process sees earlier state; cross-client with Codex | **passed** (2026-11-29, docs/integrations/mcp-clients.md) |
| Codex CLI | 0.166.0 | stdio (`codex exec`, `-c mcp_servers…`) | 21 tools | pass | pass (idempotent `client_key`) | pass (`not_found`, unknown argument `validation_failed`) | pass: new process sees earlier state; cross-client with Claude Code | **passed** (2026-11-29) |
| Gemini CLI | not installed | | | | | | | not tested |
| MCP Inspector | not installed (would need a network download) | | | | | | | not tested |

## Setup (tested snippets in docs/integrations/mcp-clients.md)
```json
{"mcpServers": {"rtic": {"command": "rtic",
  "args": ["mcp", "serve", "--actor", "agent:claude-code"]}}}
```
