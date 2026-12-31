# ADR-0014: Directory objects and cloud resources as entities; opt-in agent setup

- Status: accepted
- Date: 2026-12-31 (written after the implementation, which migration 0008 already cited)

## Context
Active Directory objects and cloud resources are not network-reachable services, so ADR-0013's interface
subjects do not fit them. Separately, an AI client could not prepare an engagement at all, although drafting
and importing are not approvals.

## Decision
1. A new subject type, `entity` (`ent_`), covers kinds `directory_object` and `cloud_resource`. Its
   `object_type` (user, computer, group, domain…) and flags live in columns and a small JSON object.
2. An entity belongs to an asset, and scope is decided on that asset: an `ad_domain`, a `cloud_account`, or
   the `host` for a computer object.
3. A flag is true, false or **null (not reported)**. Null makes a control's applicability *unknown*, never
   *not applicable*. A flag change between imports is material.
4. RTIC stores the flags that decide applicability, not ACLs, memberships, sessions or descriptions. It does
   not compute attack paths; BloodHound does.
5. `rtic mcp serve --allow-setup` grants an agent the setup and import permissions, and nothing else can be
   granted. Approval, review and export stay human-only.
   - Files: only inside folders named with `--import-root`; none by default. Enforced in the service
     context, after resolving symlinks, with one uniform refusal.
   - `--engagement` also blocks workspace-level changes (programs, engagements, packs).
   - Scope drafting is atomic, and the approval command names the exact draft and its row version.

## Consequences
- Migration 0008 rebuilds the subject-bearing tables with the checked procedure of ADR-0011.
- Every place that lists subjects must handle three types. `tests/integration/test_subject_parity.py` guards
  proposals, filters and diffs.
- `cloud_resource` and `cloud_check` exist in the schema but have no adapter yet.
