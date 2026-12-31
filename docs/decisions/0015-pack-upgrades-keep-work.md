# ADR-0015: A new pack version keeps the work already planned

- **Status:** accepted (2026-12-31). Amends ADR-0009, bullet 4 of its decision.

## Context
ADR-0009 made every pack version create new obligations next to the old ones, so that nothing is overwritten.
In practice a small update, such as adding framework references, would double the plan: assessed work would sit
beside identical open work, and coverage for the pack name would show only the new, empty half.

## Decision
1. Within one engagement, the same control ID of the same pack on the same subject and context is the same
   work, whichever pack version planned it. `generate_plan` keeps it and creates only what is missing.
2. The plan reports `kept_from_other_versions`, and names controls whose objective or expected evidence changed
   (`kept_with_changed_objective`), so a human can decide whether an old conclusion still answers them.
3. `rtic plan --reassess` creates the new version's obligations next to the old ones (the former behavior).
4. A bare pack name in coverage filters means every installed version. `name@version` stays exact.
5. Pack authors who change what a control means should give it a new control ID.

## Consequences
Obligations still record the exact pack version that planned them, and nothing is overwritten. Reports can show
two versions of one pack side by side. Accepting a proposal for a control that an older version already planned
links to that obligation.
