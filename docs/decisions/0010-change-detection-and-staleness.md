# ADR-0010: Observed-state versions, material-change rules and staleness

- **Status:** accepted (2026-11-29)

## Context
Spec §8 asks for dependency tracking: new material evidence marks dependent conclusions stale with a
visible reason, a retest is a new attempt rather than a rewrite, false alarms in change detection can be
reviewed, and prior decisions are kept. Spec §14 phase 5 gate: "changed fixture flags only dependent
records; concurrent claims remain consistent". Captures such as HAR files are partial, so a missing
observation is not evidence that something was removed.

## Decision
- **Versions.** Each import writes a `subject_version` for every asset and operation it observed, but
  only when the observed state differs from that subject's previous version. Operation state holds
  parameter names (location and name), authentication patterns (credential-carrying header names, cookie
  presence, sensitive query-parameter names: never values), response status codes and response media
  types. Asset state holds the observed origins. Versions are immutable.
- **Material change** is deterministic and limited to things never observed before on an *existing* subject:
  1. a new parameter (location and name), according to `parameter.first_seen_batch`;
  2. a new authentication pattern (in particular `none`, a request without any authentication indicator,
     where earlier imports saw only authenticated requests);
  3. a new response media type.

  Auth and media rules apply only to adapters that observe real exchanges (`AdapterInfo.observes_exchanges`,
  currently HAR), and only once an earlier exchange baseline exists. New status codes, things not
  re-observed and first observations are recorded but are **not** material.
- **Dependents.** An obligation depends on its subject operation and on the approved scope version.
  A material subject change, or a newly approved scope under which the subject no longer classifies as
  `allow`, creates one `change_record` per concluded obligation and moves freshness `current`/`retested` →
  `stale`. A conclusion is a recorded outcome or a not-applicable decision. Obligations without a
  conclusion are counted (`affected_without_conclusion`) but not changed. Outcome, review, attempts and the
  deciding attempt are untouched.
- **Triage (humans with review permission).** `confirm` → `needs_retest`; `dismiss` (false alarm; a note is
  required) → freshness returns to `current`, or to `retested` if the deciding attempt was a retest, once no
  open or confirmed change remains. Dismissed and confirmed decisions can be reversed with a new note;
  `resolved` is final. Cause fields are immutable (trigger), change records cannot be deleted, and every
  decision is audited and appears in `obligation_event`.
- **Retest.** Any attempt recorded on a stale or needs-retest obligation is a retest (`is_retest = 1`).
  It becomes the deciding attempt, resets review to `unreviewed`, sets freshness to `retested`, records the
  subject version it was performed against, and resolves the outstanding change records. Earlier attempts
  remain.
- **Tasks.** A triage task (`review_task`, kind `triage_change`) is created per affected obligation and
  closed automatically when its changes are decided or resolved. Leases are claimed with a single conditional
  `UPDATE` under `BEGIN IMMEDIATE` (one winner). Leases run 60 s to 2 h, the holder may renew or release, and
  an expired lease may be taken over. Claims grant no permission.

## Consequences
- Change detection can be wrong in both directions. False alarms are cheap to dismiss and stay visible.
  Subtle behaviour changes that do not alter the observed state (same inputs, same auth pattern) are not
  detected.
- Template-sourced not-applicable decisions also go stale on a material change, because a new parameter can
  change applicability. Expect some triage volume after large revised captures.
- Control-template changes do not stale anything: a new pack version creates new obligations next to the
  old ones (ADR-0009). Assessment contexts have no update operation, so a change means a new context.
- The archive format moved to v2 (new tables). v1 archives still restore, with empty history tables.
