# ADR-0005: Actor and permission model

- **Status:** accepted (2026-11-28)

## Context
The spec distinguishes viewing, importing, editing, approving scope, reviewing findings and
exporting evidence. AI clients must never self-approve. Client-supplied identity is not proof.

## Decision
- An actor is `kind:name`, with `kind ∈ {human, agent}`. It is resolved by the transport from trusted
  local configuration: the CLI uses `--actor`, `$RTIC_ACTOR` or the configured default, and MCP uses its launch
  arguments. Actors are registered in the `actor` table.
- Permissions are a fixed enum: `view`, `import`, `edit`, `draft`, `approve_scope`, `review`,
  `evidence_raw_access`, `retention_admin`, `export`.
- Policy in v0.1 (single-user local):
  - `human` actors get every permission.
  - `agent` actors get only `view`, `draft` and coordination claims. `approve_scope`, `review`,
    `evidence_raw_access`, `retention_admin`, `export`, `import` and `edit` are denied. This is a hard rule in
    `rtic.authorization.permissions`, not configuration.
- Every permission decision on a mutation is checked in the application service. A denial raises
  `PermissionDenied`, and both the attempt and the denial are audited.

## Consequences
Because v0.1 is a local single-OS-user tool, `--actor human:x` on the CLI is **trusted local
configuration, not authentication**. THREAT_MODEL.md documents that a same-user process can impersonate
a human. Real authentication arrives with team mode (Phase 9).
