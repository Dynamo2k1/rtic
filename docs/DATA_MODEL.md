# Data model

The source of truth is `src/rtic/storage/migrations/*.sql`, and this page summarizes it. All tables are
`STRICT`. IDs follow ADR-0003. Timestamps are UTC `YYYY-MM-DDTHH:MM:SS.ffffffZ`.

## Implemented (migration 0001)
| Table | Purpose | Key invariants |
|---|---|---|
| `schema_migrations` | Applied migrations with SHA-256 | Checksum mismatch or unknown version is a hard error |
| `workspace` | Isolation boundary; one row per database file | Trigger enforces a single row |
| `actor` | `human:<name>` / `agent:<client>` identities for attribution | Unique `(workspace, kind, name)` |
| `program` | Long-lived client or research context | Unique name per workspace |
| `engagement` | Time-bounded objective, owner, **required** `authorization_ref`, status | `starts_on <= ends_on`; status ∈ planning/active/paused/closed; `row_version` |
| `engagement_approver` | Designated scope approvers | Trigger: only `human` actors |
| `scope_version` | Versioned scope: source reference and hash, effective and expiry, permitted and prohibited activities, constraints, retention, approval | ≤1 draft and ≤1 approved per engagement (partial unique indexes); approved versions immutable except approved→superseded (trigger); no deletes; approval fields set iff approved/superseded |
| `scope_rule` | Include/exclude rule: `host`, `domain_suffix`, `cidr`, `url_prefix`, `asset_id`, optional ports and schemes | Composite FK `(engagement_id, scope_version_id)` prevents cross-engagement links; insert, update and delete only while the version is a draft (triggers); dedup on canonical `rule_key` |
| `audit_event` | Append-only log of mutations, policy decisions, approvals and denials | UPDATE/DELETE blocked by triggers; `seq` gives total order |

### Lifecycles
- **Engagement:** planning → active ⇄ paused → closed (closed is terminal). Every change bumps `row_version`, and callers
  must pass the version they saw.
- **Scope version:** draft → approved → superseded (when the next version is approved), or draft →
  withdrawn. A new draft copies the approved version's fields and rules (`based_on_id`). Approval requires a
  designated human approver, a non-empty `source_ref`, at least one include rule, an unexpired `expires_at`,
  and the exact `row_version` the approver reviewed.

### Scope rule semantics (see `authorization/scope_policy.py`)
- `host`: an exact hostname (IDNA → punycode, lowercase, trailing dot removed) or an IP literal.
- `domain_suffix`: written `*.example.test`. It matches **strict subdomains only**, so the apex needs its own rule.
  Single-label suffixes such as `*.com` are rejected.
- `cidr`: strict network (host bits set → rejected).
- `url_prefix`: `scheme://host[:port]/path`, matched on segment boundaries (`/api` ≠ `/apix`). The default port
  comes from the scheme.
- `asset_id`: exact, case-sensitive opaque identifier.
- No DNS resolution: an IP target never matches a hostname rule, and a hostname target never matches an IP rule.

## Implemented (migration 0002: evidence and web inventory)
| Table | Purpose | Key invariants |
|---|---|---|
| `import_batch` | One committed import: adapter and version, file basename, SHA-256, size, idempotency key, scope version, redaction policy, summary | Unique `(engagement, idempotency_key)` |
| `source_record` | One per input entry: source key, original SHA-256, observed time, normalized origin, scope decision and matched rules, status `accepted`/`quarantined`/`rejected` | Composite FK to its batch |
| `evidence_artifact` | Redacted, inert JSON of an accepted entry, with `original_sha256` ≠ `derived_sha256` | Immutable (trigger); `raw_retained = 0` enforced |
| `asset` | Host (DNS name or IP literal) | Unique `(engagement, kind, identity_key)` |
| `interface` | Web origin `scheme://host:port` | Unique per engagement; FK to asset in the same engagement |
| `operation` | `method` + exact normalized path (+ GraphQL type and name, NULL = unknown), scope decision `allow`/`needs_review`, observation count | Unique identity key per engagement |
| `operation_alias` | Raw observed paths (redacted) | |
| `parameter` | Name + location (query, header, cookie, body_json, body_form, graphql_variable); never values | Unique `(operation, location, name)` |
| `record_subject` | Provenance links: which source record supports which asset, interface, operation, parameter or evidence | |
| `relationship` | Typed edges: `exposes`, `contains`, `has_parameter` (`redirects_to`, `supported_by` reserved) | Unique `(engagement, src, rel, dst)` |
| `search_index` | FTS5 over redacted text only | Rebuildable (`rtic inventory reindex`) |

## Implemented (migration 0003: obligations)
| Table | Purpose | Key invariants |
|---|---|---|
| `control_pack` / `control_template` | Installed, versioned, data-only packs and their controls | `(pack_id, version)` unique and immutable |
| `assessment_context` | Role or environment label plus assumptions (no secrets) | Unique label per engagement |
| `assessment_obligation` | Template × operation × context, with `applicability`, `execution`, `outcome`, `review`, `freshness`, owner, priority, due date, blocker, N/A reason, scope version and deciding attempt | Unique `(engagement, template, subject, context)`; CHECKs: blocked ⇒ blocker, N/A ⇒ reason, completed ⇒ outcome, outcome ⇒ deciding attempt, review ⇒ completed or N/A |
| `attempt` / `attempt_evidence` | Immutable record of performed work (`recorded`) or an AI or other `proposed` attempt, with outcome, conditions, limitations and evidence | No UPDATE or DELETE (triggers) |
| `obligation_event` | Append-only history of every dimension change, with reason and attempt | No UPDATE or DELETE |
| `scanner_result` / `scanner_sighting` | What a scanner reported, one row per rule, matcher and place, and every row that reported it (ADR-0016) | Unique `(engagement, recipe, fingerprint)`; dismissed needs a reason; decided ⇔ actor set |
| `finding` / `finding_link` | Draft, confirmed or rejected findings linked to attempts and supporting or contradicting evidence; optional CVSS vector (the score is computed, never stored) and CWE ID | Confirmed or rejected ⇔ reviewer set |

## Implemented (migration 0004: proposals)
| Table | Purpose | Key invariants |
|---|---|---|
| `proposal` | Draft observations, review notes and obligation proposals (AI or operator) awaiting a human decision | Open ⇔ undecided; unique `client_key` per actor |

## Implemented (migration 0005: history, ADR-0010)
| Table | Purpose | Key invariants |
|---|---|---|
| `subject_version` | Observed state of an asset or operation per import, written only when it differs from the previous version; `changes` against all earlier versions, `material` flag and reasons | Immutable (trigger); unique `(subject, version_no)` and `(subject, batch)` |
| `assessment_obligation.subject_version_id`, `attempt.subject_version_id` | The version a plan or attempt was based on | |
| `change_record` | Why a concluded obligation became stale (cause: subject version or scope version), freshness before, and human triage (`open` → `confirmed`/`dismissed`, `resolved` by a retest) | Cause columns immutable (trigger), no DELETE; unique `(obligation, cause)`; confirm or dismiss ⇒ note; resolved ⇒ attempt |
| `review_task` | Coordination record with a bounded claim lease (`open`, `claimed`, `done`, `cancelled`) | claimed ⇔ holder and expiry; closed ⇔ closer; one active task per `(kind, subject)` |

## Implemented (migration 0006: API definitions, ADR-0011)
| Change | Purpose |
|---|---|
| `operation.declared_count` | Number of API definition entries declaring the operation. It is kept apart from `observation_count`, which counts observed traffic only |
| `parameter.location` adds `path` | Declared path template parameters (`/items/{itemId}`) |
| `evidence_artifact.kind` adds `api_definition` | A minimized summary of a declared operation, not an observed exchange. Inventory adapter rows are now stored as `inventory_row` (they were previously stored as `http_exchange`) |

`parameter` and `evidence_artifact` were rebuilt with SQLite's 12-step procedure. The migration runs with foreign
keys off and must pass `PRAGMA foreign_key_check` before it commits.

## Implemented (migration 0011: proof)
| Change | Purpose |
|---|---|
| `attempt_evidence.role`, `.quote` | What a piece of evidence is for (`proof`, `baseline`, `context`) and the words in it that show the result. NULL = not stated. The comparison with the evidence runs on every read and is never stored |
| `attempt.not_tried` | Variants the test left out. NULL = recorded before RTIC asked |

## Implemented (migration 0012: saved views)

`saved_view` (`viw_`) holds a name, the list (`matrix` or `results`) and its filters and sort order as JSON. It belongs to
the workspace, so a view cannot hold the ID of one record, and engagement archives leave it out. The filters are checked
by the code that reads the list, both when a view is saved and when it is counted.

## Implemented (migration 0013: accepted risk)

`risk_acceptance` (`rsk_`) says who accepts a confirmed finding, why and until which day. A row is fixed: it can only be
ended, and a renewal is a new row, so every decision stays. Whether it still holds is computed from `until` on every read.
Nothing runs in the background, so a passed day shows up as a next step in the brief and in the report check, not as a
task record. The retest state of a finding is not stored at all: it follows from the attempts on the checks that showed it
(`application/retests.py`).

## Planned (later migrations, not yet implemented)
Hypotheses as a separate type, retention and purge workflows. See spec §7 and ROADMAP.md.
