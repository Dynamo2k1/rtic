# ADR-0017: A cloud account is a few subjects, and only a failed check is a result

- Status: accepted
- Date: 2027-01-01

## Context
A cloud posture tool such as Prowler reports one row per check and resource. A real account easily gives tens of
thousands of rows. Three things can go wrong when they are imported:
- One obligation per resource buries the assessor. People assess "is anything stored here public?", not 900 buckets.
- "Passed" is taken as a conclusion, or a muted failure as passed.
- A smaller second scan looks like progress.

## Decision
1. **Subjects.** An account (`provider:account`) is an asset, and scope decides on it with an `asset_id` rule. It gets six
   `entity` subjects of kind `cloud_resource`: the account itself, storage, databases, network, compute, and keys and
   secrets. A Kubernetes cluster is one subject of type `cluster`. Single resources are not inventoried. They stay
   visible in results and evidence.
2. **All areas from the first import.** An area without reported resources exists with `resources_reported` = null, so its
   obligations are *unknown* instead of missing. The flag never goes back from true to null: a smaller scan does not
   show that nothing is left. Its change from null to true is material for that area only.
3. **Verdicts.** `FAIL` becomes a scanner result (ADR-0016), also when it was muted in the tool; the muting is shown.
   `PASS` and `MANUAL` become evidence that a person can cite. No verdict sets an outcome.
4. **Later passes.** The same check on the same resource has the same source key in every scan. If it passes later, the
   result says so. It stays open until a person records a retest.
5. **Packs.** A control may name the `object_types` it is about. Other types are not planned at all, like an operation is
   not planned for an interface control. This keeps a cloud account at 25 obligations without "not applicable" rows. The
   `cloud` pack is provider-neutral: one objective per topic and area.
6. **Never read:** `resources[].data` (raw configuration, which can hold passwords), labels, tags and notes.

## Consequences
- No migration: the subject type, the asset kind and the evidence kind exist since migration 0008.
- The list of services per area is maintained by hand. An unknown service counts for the account as a whole.
- Older RTIC versions refuse a pack that uses `object_types`, because packs forbid unknown fields.
