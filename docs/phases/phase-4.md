# Phase 4: MCP and continuity

**Status:** gate verified with the official SDK client (2026-11-29). Third-party clients are not yet tested
(they need owner approval).

## Exit gate (spec §14) and evidence
| Gate item | Evidence |
|---|---|
| Actual MCP roundtrip | `test_stdio_roundtrip_restart_and_cross_process` launches real `rtic mcp serve` subprocesses (network guard installed in the child) via `mcp.Client(StdioServerParameters)`: discovery of the 15 frozen tools, reads, a draft write |
| Restart persistence | the same test closes the server, starts a new process with a different actor, and finds the proposal in `get_engagement_context` |
| Independent clients see the same state | two concurrent stdio servers return identical coverage, and a human service context sees the AI proposal |
| Forbidden writes rejected | no admin, approval, review, import, export, exec or fetch tools exist (`test_tool_discovery_matches_frozen_contract`); a human actor is refused (`test_human_actor_refused`, `test_stdio_refuses_human_actor`); draft tools never change assessment state (`test_draft_tools_never_change_assessment_state`) |
| Unsafe input rejected | unknown arguments rejected by middleware (stdio and in-process); limits, depth, string lengths and enums enforced; foreign evidence and records not found; engagement restriction enforced |
| Prompt-injection boundary | injected text in evidence and review notes is returned as labeled untrusted data and stored verbatim with no state effect; agent-submitted text is secret-scrubbed |

## Commands and results
```
uv run pytest -q → 272 passed (11 MCP contract tests, 2 of them real stdio subprocess tests)
ruff, mypy --strict → clean
```

## Notes
- The SDK silently drops unknown tool arguments. RTIC rejects them in a `ServerMiddleware` before validation.
- Reads are not audited (spec §7 lists mutations, policy decisions, approvals and exports). Scope classification is
  audited as a policy decision.
- Review-task leases (`claim_review_task` …) are deferred to Phase 5, as documented in docs/MCP.md.
