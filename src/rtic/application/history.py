"""Historical intelligence (spec §8 change detection, §14 phase 5).

- **Subject versions:** each import records the observed state of every asset and operation it saw.
  A new version is written only when that state differs from the previous version.
- **Material change:** a documented, deterministic rule (ADR-0010) decides whether a new version
  can invalidate conclusions: a parameter never observed before, an authentication pattern never
  observed before (for example, a request without any authentication indicator to an operation
  only ever seen authenticated), or a response media type never observed before. Not re-observing
  something is never treated as removal, because captures are partial.
- **Staleness:** concluded obligations on a materially changed subject become ``stale`` with a
  change record that says why. Older attempts, outcomes and reviews are kept unchanged.
- **Triage:** a human confirms (``needs_retest``) or dismisses (false alarm) each change record.
  A retest is a new attempt and resolves the outstanding change records.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from rtic.application import obligations as obl
from rtic.application import tasks
from rtic.application.context import ServiceContext
from rtic.authorization import scope_policy
from rtic.domain.clock import now_text, parse_text, utcnow
from rtic.domain.enums import Decision, Permission
from rtic.domain.ids import new_id
from rtic.domain.models import ScopeVersion
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed
from rtic.evidence.redaction import is_sensitive_name
from rtic.ingestion.base import canonical_sha256

# Request headers whose presence indicates the request carried credentials. Names only; values are
# never inspected or stored by change detection.
AUTH_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-amz-security-token",
    }
)
NO_AUTH = "none"
STALE_FRESHNESS = obl.STALE_FRESHNESS
MAX_LIST = 200
MATERIAL_RULES = (
    "a parameter (location and name) never observed before on an existing operation",
    "an authentication pattern never observed before on an existing operation, for example a "
    "request with no authentication indicator where earlier imports only saw authenticated ones",
    "a response media type never observed before on an existing operation",
    "a network service whose identified name, product, version or TLS status differs from the "
    "previous scan",
    "a directory object or cloud resource whose type or reported flags (for example Kerberos "
    "pre-authentication, delegation or SPN presence) differ from the previous collection",
)
NON_MATERIAL = (
    "new response status codes (recorded, informational)",
    "parameters or patterns not re-observed (captures are partial; absence is not removal)",
    "first observation of a new subject (it has no earlier conclusions)",
)


def auth_pattern(headers: Iterable[tuple[str, str]], query_names: Iterable[str]) -> str:
    """Names of credential-carrying inputs present in one request, e.g. 'authorization+cookie'."""
    found: set[str] = set()
    for name, value in headers:
        lk = name.lower()
        if lk in AUTH_HEADERS:
            found.add(lk)
        elif lk == "cookie" and "=" in value:
            found.add("cookie")
    for q in query_names:
        if is_sensitive_name(q):
            found.add("query_credential")
    return "+".join(sorted(found)) or NO_AUTH


@dataclass
class OperationState:
    parameters: set[tuple[str, str]] = field(default_factory=set)
    auth_patterns: set[str] = field(default_factory=set)
    statuses: set[int] = field(default_factory=set)
    media_types: set[str] = field(default_factory=set)
    exchanges: bool = False

    def observed(self) -> dict[str, Any]:
        return {
            "parameters": sorted([list(p) for p in self.parameters]),
            "auth_patterns": sorted(self.auth_patterns) if self.exchanges else None,
            "response_statuses": sorted(self.statuses) if self.exchanges else None,
            "response_media_types": sorted(self.media_types) if self.exchanges else None,
        }


@dataclass(frozen=True)
class MaterialChange:
    subject_id: str
    version_id: str
    reasons: tuple[str, ...]


def _prior_versions(conn: sqlite3.Connection, subject_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT id, version_no, observed, observed_sha256 FROM subject_version"
        " WHERE subject_id = ? ORDER BY version_no",
        (subject_id,),
    ).fetchall()


def _union(prior: list[sqlite3.Row], key: str) -> set[Any] | None:
    """Union of a field over earlier versions; None when no earlier version observed it."""
    seen: set[Any] = set()
    observed_any = False
    for row in prior:
        value = json.loads(row["observed"]).get(key)
        if value is not None:
            observed_any = True
            seen.update(value)
    return seen if observed_any else None


def _insert_version(
    conn: sqlite3.Connection,
    eid: str,
    batch: str,
    subject_type: str,
    subject_id: str,
    version_no: int,
    observed: dict[str, Any],
    sha: str,
    changes: dict[str, Any],
    reasons: list[str],
) -> str:
    vid = new_id("ver")
    conn.execute(
        "INSERT INTO subject_version(id, engagement_id, subject_type, subject_id, version_no,"
        " import_batch_id, observed, observed_sha256, changes, material, material_reasons,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            vid,
            eid,
            subject_type,
            subject_id,
            version_no,
            batch,
            json.dumps(observed, sort_keys=True),
            sha,
            json.dumps(changes, sort_keys=True),
            int(bool(reasons)),
            json.dumps(reasons),
            now_text(),
        ),
    )
    return vid


def record_versions(
    conn: sqlite3.Connection,
    eid: str,
    batch: str,
    operations: dict[str, OperationState],
    assets: dict[str, set[str]],
    services: dict[str, dict[str, Any]] | None = None,
    entities: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[MaterialChange], dict[str, int]]:
    """Write subject versions for one import batch (inside its transaction)."""
    material: list[MaterialChange] = []
    counts = {"operation_versions": 0, "asset_versions": 0, "changed_operations": 0}
    if entities:
        counts["entity_versions"] = 0
        counts["changed_entities"] = 0
    for ent_id in sorted(entities or {}):
        observed_e = (entities or {})[ent_id]
        sha, _ = canonical_sha256(observed_e)
        prior = _prior_versions(conn, ent_id)
        if prior and prior[-1]["observed_sha256"] == sha:
            continue
        changes_e: dict[str, Any] = {}
        reasons_e: list[str] = []
        if not prior:
            changes_e["first_observation"] = True
        else:
            before = json.loads(prior[-1]["observed"])
            if before.get("object_type") != observed_e.get("object_type"):
                changes_e["object_type"] = {
                    "before": before.get("object_type"),
                    "after": observed_e.get("object_type"),
                }
                reasons_e.append(
                    f"object type changed: {before.get('object_type')} -> "
                    f"{observed_e.get('object_type')}"
                )
            old_a, new_a = before.get("attributes") or {}, observed_e.get("attributes") or {}
            for flag in sorted(set(old_a) | set(new_a)):
                if old_a.get(flag) != new_a.get(flag):
                    changes_e[flag] = {"before": old_a.get(flag), "after": new_a.get(flag)}
                    reasons_e.append(
                        f"flag {flag} changed: {_show(old_a.get(flag))} -> {_show(new_a.get(flag))}"
                    )
            if before.get("name") != observed_e.get("name"):
                changes_e["name"] = {"before": before.get("name"), "after": observed_e.get("name")}
        vid = _insert_version(
            conn,
            eid,
            batch,
            "entity",
            ent_id,
            len(prior) + 1,
            observed_e,
            sha,
            changes_e,
            reasons_e,
        )
        counts["entity_versions"] += 1
        if reasons_e:
            counts["changed_entities"] += 1
            material.append(MaterialChange(ent_id, vid, tuple(reasons_e)))
    if services:
        counts["service_versions"] = 0
        counts["changed_services"] = 0
    for ifc_id in sorted(services or {}):
        observed_s = (services or {})[ifc_id]
        sha, _ = canonical_sha256(observed_s)
        prior = _prior_versions(conn, ifc_id)
        if prior and prior[-1]["observed_sha256"] == sha:
            continue
        changes_s: dict[str, Any] = {}
        reasons_s: list[str] = []
        if not prior:
            changes_s["first_observation"] = True
        else:
            before = json.loads(prior[-1]["observed"])
            for key, label in SERVICE_FIELDS:
                if before.get(key) != observed_s.get(key):
                    changes_s[key] = {"before": before.get(key), "after": observed_s.get(key)}
                    reasons_s.append(
                        f"service {label} changed: {_show(before.get(key))} -> "
                        f"{_show(observed_s.get(key))}"
                    )
        vid = _insert_version(
            conn,
            eid,
            batch,
            "interface",
            ifc_id,
            len(prior) + 1,
            observed_s,
            sha,
            changes_s,
            reasons_s,
        )
        counts["service_versions"] += 1
        if reasons_s:
            counts["changed_services"] += 1
            material.append(MaterialChange(ifc_id, vid, tuple(reasons_s)))
    for op_id in sorted(operations):
        state = operations[op_id]
        observed = state.observed()
        sha, _ = canonical_sha256(observed)
        prior = _prior_versions(conn, op_id)
        if prior and prior[-1]["observed_sha256"] == sha:
            continue
        changes: dict[str, Any] = {}
        reasons: list[str] = []
        if _first_seen(conn, "operation", op_id) == batch:
            changes["first_observation"] = True
        else:
            new_params = [
                (str(r[0]), str(r[1]))
                for r in conn.execute(
                    "SELECT location, name FROM parameter WHERE operation_id = ?"
                    " AND first_seen_batch = ? ORDER BY location, name",
                    (op_id, batch),
                )
            ]
            if new_params:
                changes["new_parameters"] = [list(p) for p in new_params]
                reasons += [f"new parameter {loc}:{name}" for loc, name in new_params[:20]]
                if len(new_params) > 20:
                    reasons.append(f"and {len(new_params) - 20} more new parameters")
            known_old = conn.execute(
                "SELECT count(*) FROM parameter WHERE operation_id = ? AND first_seen_batch != ?",
                (op_id, batch),
            ).fetchone()[0]
            missing = known_old - len(state.parameters - set(new_params))
            if missing > 0:
                changes["parameters_not_reobserved"] = missing
            if state.exchanges:
                known_auth = _union(prior, "auth_patterns")
                if known_auth is not None:
                    fresh = sorted(state.auth_patterns - known_auth)
                    if fresh:
                        changes["new_auth_patterns"] = fresh
                        for pattern in fresh:
                            if pattern == NO_AUTH:
                                reasons.append(
                                    "observed without authentication indicators (earlier: "
                                    + ", ".join(sorted(known_auth))
                                    + ")"
                                )
                            else:
                                reasons.append(f"new authentication pattern {pattern}")
                else:
                    changes["first_exchange_observation"] = True
                known_media = _union(prior, "response_media_types")
                if known_media is not None:
                    fresh_media = sorted(state.media_types - known_media)
                    if fresh_media:
                        changes["new_response_media_types"] = fresh_media
                        reasons += [f"new response media type {m}" for m in fresh_media]
                known_status = _union(prior, "response_statuses")
                if known_status is not None:
                    fresh_status = sorted(state.statuses - known_status)
                    if fresh_status:
                        changes["new_response_statuses"] = fresh_status
        vid = _insert_version(
            conn,
            eid,
            batch,
            "operation",
            op_id,
            len(prior) + 1,
            observed,
            sha,
            changes,
            reasons,
        )
        counts["operation_versions"] += 1
        if prior and changes:
            counts["changed_operations"] += 1
        if reasons:
            material.append(MaterialChange(op_id, vid, tuple(reasons)))
    for asset_id in sorted(assets):
        observed_a: dict[str, Any] = {"interfaces": sorted(assets[asset_id])}
        sha, _ = canonical_sha256(observed_a)
        prior = _prior_versions(conn, asset_id)
        if prior and prior[-1]["observed_sha256"] == sha:
            continue
        changes_a: dict[str, Any] = {}
        if not prior:
            changes_a["first_observation"] = True
        else:
            new_ifc = sorted(set(assets[asset_id]) - (_union(prior, "interfaces") or set()))
            if new_ifc:
                changes_a["new_interfaces"] = new_ifc
        _insert_version(
            conn, eid, batch, "asset", asset_id, len(prior) + 1, observed_a, sha, changes_a, []
        )
        counts["asset_versions"] += 1
    return material, counts


SERVICE_FIELDS = (
    ("service_name", "name"),
    ("product", "product"),
    ("version", "version"),
    ("tls", "TLS"),
)


def _show(value: Any) -> str:
    if value is None:
        return "unknown"
    if value in (0, 1) and not isinstance(value, str):
        return "on" if value else "off"
    return str(value)


def _first_seen(conn: sqlite3.Connection, table: str, subject_id: str) -> str:
    row = conn.execute(
        f"SELECT first_seen_batch FROM {table} WHERE id = ?",  # noqa: S608 - constant table
        (subject_id,),
    ).fetchone()
    return str(row[0]) if row else ""


def latest_version_id(conn: sqlite3.Connection, subject_id: str) -> str | None:
    row = conn.execute(
        "SELECT id FROM subject_version WHERE subject_id = ? ORDER BY version_no DESC LIMIT 1",
        (subject_id,),
    ).fetchone()
    return str(row[0]) if row else None


# ------------------------------------------------------------------ staleness


def _concluded(ob: sqlite3.Row | dict[str, Any]) -> bool:
    return bool(ob["outcome"] != "unset" or ob["applicability"] == "not_applicable")


def mark_stale(
    ctx: ServiceContext,
    eid: str,
    *,
    cause_type: str,
    changes: Iterable[tuple[str, str, str]],
    import_batch_id: str | None = None,
) -> dict[str, Any]:
    """Mark concluded obligations on changed subjects stale (inside the caller's transaction).

    ``changes`` holds (subject_id, cause_id, reason). Obligations without a conclusion are only
    counted: there is nothing to invalidate yet.
    """
    marked: list[str] = []
    records = 0
    unconcluded: set[str] = set()
    stamp = now_text()
    for subject_id, cause_id, reason in changes:
        rows = ctx.conn.execute(
            "SELECT * FROM assessment_obligation WHERE engagement_id = ? AND subject_id = ?"
            " ORDER BY id",
            (eid, subject_id),
        ).fetchall()
        for ob in rows:
            if not _concluded(ob):
                unconcluded.add(ob["id"])
                continue
            chg = new_id("chg")
            cur = ctx.conn.execute(
                "INSERT OR IGNORE INTO change_record(id, engagement_id, obligation_id, cause_type,"
                " cause_id, import_batch_id, from_version_id, reason, freshness_before,"
                " detected_at, detected_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    chg,
                    eid,
                    ob["id"],
                    cause_type,
                    cause_id,
                    import_batch_id,
                    ob["subject_version_id"],
                    reason[:2000],
                    ob["freshness"],
                    stamp,
                    ctx.actor.id,
                ),
            )
            if cur.rowcount != 1:
                continue
            records += 1
            if ob["freshness"] not in STALE_FRESHNESS:
                obl._update(
                    ctx, dict(ob), ob["row_version"], {"freshness": "stale"}, f"{chg}: {reason}"
                )
                marked.append(ob["id"])
            tasks.ensure_task(
                ctx,
                eid,
                kind="triage_change",
                subject_id=ob["id"],
                title=f"Triage change affecting obligation {ob['id']}",
            )
    return {
        "change_records": records,
        "obligations_marked_stale": len(marked),
        "marked_stale": marked[:MAX_LIST],
        "affected_without_conclusion": len(unconcluded),
    }


def mark_stale_for_scope(ctx: ServiceContext, eid: str, scope: ScopeVersion) -> dict[str, Any]:
    """After a scope version is approved: conclusions whose subject is no longer 'allow'."""
    eng = ctx.engagement(eid)
    now = utcnow()
    if scope.effective_from is not None and parse_text(scope.effective_from) > now:
        now = parse_text(scope.effective_from)
    with_obligations = {
        r[0]
        for r in ctx.conn.execute(
            "SELECT DISTINCT subject_id FROM assessment_obligation WHERE engagement_id = ?", (eid,)
        )
    }
    changes = []
    for sub in obl.plan_subjects(ctx.conn, eid, only=with_obligations):
        d = scope_policy.classify(
            engagement_id=eid,
            engagement_status=eng.status,
            scope=scope,
            target=sub.target,
            asset_id=sub.asset_id,
            now=now,
        )
        if d.decision is not Decision.ALLOW:
            why = "; ".join(d.reasons)[:500]
            changes.append(
                (
                    sub.subject_id,
                    scope.id,
                    f"scope v{scope.version_no} classifies the subject as"
                    f" {d.decision.value}: {why}",
                )
            )
    return mark_stale(ctx, eid, cause_type="scope_version", changes=changes)


# ------------------------------------------------------------------ triage

_CHANGE_TRANSITIONS = {
    "open": {"confirmed", "dismissed"},
    "confirmed": {"dismissed"},
    "dismissed": {"confirmed"},
    "resolved": set(),
}


def _change_view(row: sqlite3.Row) -> dict[str, Any]:
    return dict(row)


def get_change(ctx: ServiceContext, engagement_id: str, change_id: str) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="change.get", subject_type="change_record", engagement_id=eng.id
    )
    row = ctx.conn.execute(
        "SELECT * FROM change_record WHERE id = ? AND engagement_id = ?", (change_id, eng.id)
    ).fetchone()
    if row is None:
        raise NotFound("change record not found in this engagement")
    return _change_view(row)


def list_changes(
    ctx: ServiceContext,
    engagement_id: str,
    *,
    status: str | None = None,
    obligation_id: str | None = None,
    after: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="change.list", subject_type="change_record", engagement_id=eng.id
    )
    if status is not None and status not in _CHANGE_TRANSITIONS:
        raise ValidationFailed(f"invalid change status {status!r}")
    lim = max(1, min(limit, 100))
    clauses, params = ["engagement_id = ?"], [eng.id]
    if status:
        clauses.append("status = ?")
        params.append(status)
    if obligation_id:
        clauses.append("obligation_id = ?")
        params.append(obligation_id)
    if after:
        clauses.append("id > ?")
        params.append(after)
    rows = ctx.conn.execute(
        f"SELECT * FROM change_record WHERE {' AND '.join(clauses)} ORDER BY id LIMIT ?",  # noqa: S608
        (*params, lim + 1),
    ).fetchall()
    items = [_change_view(r) for r in rows[:lim]]
    return {
        "items": items,
        "next_cursor": items[-1]["id"] if len(rows) > lim else None,
        "limit": lim,
    }


def _restored_freshness(ctx: ServiceContext, ob: dict[str, Any]) -> str:
    if ob["deciding_attempt_id"]:
        row = ctx.conn.execute(
            "SELECT is_retest FROM attempt WHERE id = ?", (ob["deciding_attempt_id"],)
        ).fetchone()
        if row and row[0]:
            return "retested"
    return "current"


def decide_change(
    ctx: ServiceContext,
    engagement_id: str,
    change_id: str,
    decision: str,
    note: str,
    expected_row_version: int,
) -> dict[str, Any]:
    """Human triage: 'confirm' (the change matters; retest needed) or 'dismiss' (false alarm)."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action=f"change.{decision}",
        subject_type="change_record",
        subject_id=change_id,
        engagement_id=eng.id,
    )
    target = {"confirm": "confirmed", "dismiss": "dismissed"}.get(decision)
    if target is None:
        raise ValidationFailed("decision must be 'confirm' or 'dismiss'")
    note = ctx.scrub(note.strip())
    if not note:
        raise ValidationFailed(f"'{decision}' requires a note explaining the decision")
    row = ctx.conn.execute(
        "SELECT * FROM change_record WHERE id = ? AND engagement_id = ?", (change_id, eng.id)
    ).fetchone()
    if row is None:
        raise NotFound("change record not found in this engagement")
    if target not in _CHANGE_TRANSITIONS[row["status"]]:
        raise InvalidTransition(f"change record cannot move from '{row['status']}' to '{target}'")
    with ctx.write() as conn:
        cur = conn.execute(
            "UPDATE change_record SET status = ?, decided_at = ?, decided_by = ?,"
            " decision_note = ?, row_version = row_version + 1"
            " WHERE id = ? AND engagement_id = ? AND row_version = ?",
            (
                target,
                now_text(),
                ctx.actor.id,
                note[:2000],
                change_id,
                eng.id,
                expected_row_version,
            ),
        )
        if cur.rowcount != 1:
            raise Conflict(
                "change record changed concurrently; reload and retry",
                expected_row_version=expected_row_version,
                current_row_version=row["row_version"],
            )
        ob = obl.load_obligation(ctx, eng.id, row["obligation_id"])
        outstanding = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT status, count(*) FROM change_record WHERE obligation_id = ?"
                " AND status IN ('open', 'confirmed') GROUP BY status",
                (ob["id"],),
            )
        }
        if outstanding.get("confirmed"):
            fresh = "needs_retest"
        elif outstanding.get("open"):
            fresh = "stale"
        else:
            fresh = _restored_freshness(ctx, ob)
        if fresh != ob["freshness"]:
            obl._update(
                ctx, ob, ob["row_version"], {"freshness": fresh}, f"{change_id} {target}: {note}"
            )
        if not outstanding:
            tasks.close_for_subject(
                ctx, eng.id, kind="triage_change", subject_id=ob["id"], note=f"{change_id} {target}"
            )
        ctx.audit(
            action=f"change.{decision}",
            subject_type="change_record",
            subject_id=change_id,
            engagement_id=eng.id,
            detail={
                "obligation_id": ob["id"],
                "from": row["status"],
                "to": target,
                "freshness": fresh,
            },
        )
    return get_change(ctx, eng.id, change_id)


# ------------------------------------------------------------------ reads


def list_versions(
    ctx: ServiceContext, engagement_id: str, subject_id: str, limit: int = 50
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="version.list", subject_type="subject_version", engagement_id=eng.id
    )
    lim = max(1, min(limit, 200))
    rows = ctx.conn.execute(
        "SELECT * FROM subject_version WHERE engagement_id = ? AND subject_id = ?"
        " ORDER BY version_no DESC LIMIT ?",
        (eng.id, subject_id, lim),
    ).fetchall()
    return {
        "subject_id": subject_id,
        "items": [
            {
                **dict(r),
                "observed": json.loads(r["observed"]),
                "changes": json.loads(r["changes"]),
                "material_reasons": json.loads(r["material_reasons"]),
                "material": bool(r["material"]),
            }
            for r in rows
        ],
        "limit": lim,
    }


def _batch(ctx: ServiceContext, eid: str, batch_id: str | None) -> sqlite3.Row:
    row: sqlite3.Row | None
    if batch_id:
        row = ctx.conn.execute(
            "SELECT id, created_at, source_name, adapter FROM import_batch"
            " WHERE id = ? AND engagement_id = ?",
            (batch_id, eid),
        ).fetchone()
    else:
        row = ctx.conn.execute(
            "SELECT id, created_at, source_name, adapter FROM import_batch"
            " WHERE engagement_id = ? ORDER BY created_at DESC, id DESC LIMIT 1",
            (eid,),
        ).fetchone()
    if row is None:
        raise NotFound("import batch not found in this engagement")
    return row


_OP_LABEL = (
    "SELECT op.id, op.method, op.path, op.protocol, op.graphql_operation_name,"
    " i.identity_key AS origin FROM operation op JOIN interface i ON i.id = op.interface_id"
)


def _entity_diff(
    conn: sqlite3.Connection, eid: str, b: sqlite3.Row
) -> dict[str, list[dict[str, Any]]]:
    """New, changed and not re-observed directory objects or cloud resources of one import.

    "Not re-observed" covers only what the import could have contained: the same object types in
    the same domain or account. A users file says nothing about groups.
    """
    rows = conn.execute(
        "SELECT e.id, e.kind, e.object_type, e.name, e.identity_key, e.first_seen_batch,"
        " a.kind AS asset_kind, a.identity_key AS asset,"
        " (fb.created_at, fb.id) < (?, ?) AS known_before,"
        " EXISTS (SELECT 1 FROM record_subject rs JOIN source_record s"
        " ON s.id = rs.source_record_id WHERE rs.subject_type = 'entity'"
        " AND rs.subject_id = e.id AND s.import_batch_id = ?) AS seen"
        " FROM entity e JOIN asset a ON a.id = e.asset_id"
        " JOIN import_batch fb ON fb.id = e.first_seen_batch"
        " WHERE e.engagement_id = ? ORDER BY e.name, e.id",
        (b["created_at"], b["id"], b["id"], eid),
    ).fetchall()

    def group(r: sqlite3.Row) -> tuple[str, str, str]:
        # A computer sits on its own host asset, so compare it by its DNS domain instead.
        where = r["asset"].partition(".")[2] if r["asset_kind"] == "host" else r["asset"]
        return r["kind"], r["object_type"], where

    def view(r: sqlite3.Row) -> dict[str, Any]:
        return {k: r[k] for k in ("id", "kind", "object_type", "name", "identity_key")}

    covered = {group(r) for r in rows if r["seen"]}
    new = [view(r) for r in rows if r["first_seen_batch"] == b["id"]]
    missing = [view(r) for r in rows if r["known_before"] and not r["seen"] and group(r) in covered]
    changed = []
    for r in conn.execute(
        "SELECT v.id AS version_id, v.version_no, v.changes, v.material, v.material_reasons,"
        " e.id, e.kind, e.object_type, e.name, e.identity_key FROM subject_version v"
        " JOIN entity e ON e.id = v.subject_id WHERE v.engagement_id = ? AND v.import_batch_id = ?"
        " AND v.subject_type = 'entity' AND v.version_no > 1 ORDER BY e.name, e.id",
        (eid, b["id"]),
    ):
        changes = json.loads(r["changes"])
        if changes:
            changed.append(
                {
                    **dict(r),
                    "changes": changes,
                    "material": bool(r["material"]),
                    "material_reasons": json.loads(r["material_reasons"]),
                }
            )
    return {"new": new, "changed": changed, "not_reobserved": missing}


def import_diff(
    ctx: ServiceContext, engagement_id: str, batch_id: str | None = None, *, limit: int = 50
) -> dict[str, Any]:
    """What an import changed: new, changed, re-observed and not re-observed records, and the
    conclusions it made stale. Works for any historical batch."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="import.diff", subject_type="import_batch", engagement_id=eng.id
    )
    lim = max(1, min(limit, MAX_LIST))
    b = _batch(ctx, eng.id, batch_id)
    conn = ctx.conn
    prev = conn.execute(
        "SELECT id, created_at, source_name FROM import_batch WHERE engagement_id = ?"
        " AND (created_at, id) < (?, ?) ORDER BY created_at DESC, id DESC LIMIT 1",
        (eng.id, b["created_at"], b["id"]),
    ).fetchone()
    observed = {
        r[0]
        for r in conn.execute(
            "SELECT DISTINCT rs.subject_id FROM record_subject rs JOIN source_record s"
            " ON s.id = rs.source_record_id WHERE s.import_batch_id = ?"
            " AND rs.subject_type = 'operation'",
            (b["id"],),
        )
    }
    labels = {
        r["id"]: dict(r) for r in conn.execute(_OP_LABEL + " WHERE op.engagement_id = ?", (eng.id,))
    }
    new_ops = sorted(
        r[0]
        for r in conn.execute(
            "SELECT id FROM operation WHERE engagement_id = ? AND first_seen_batch = ?",
            (eng.id, b["id"]),
        )
    )
    versions = conn.execute(
        "SELECT * FROM subject_version WHERE engagement_id = ? AND import_batch_id = ?"
        " AND subject_type = 'operation' AND version_no > 1 ORDER BY subject_id",
        (eng.id, b["id"]),
    ).fetchall()
    changed = []
    for v in versions:
        ch = json.loads(v["changes"])
        if not ch:
            continue
        changed.append(
            {
                **labels.get(v["subject_id"], {"id": v["subject_id"]}),
                "version_id": v["id"],
                "version_no": v["version_no"],
                "changes": ch,
                "material": bool(v["material"]),
                "material_reasons": json.loads(v["material_reasons"]),
            }
        )
    changed_ids = {c["id"] for c in changed}
    known_before = {
        r[0]
        for r in conn.execute(
            "SELECT o.id FROM operation o JOIN import_batch fb ON fb.id = o.first_seen_batch"
            " WHERE o.engagement_id = ? AND (fb.created_at, fb.id) < (?, ?)",
            (eng.id, b["created_at"], b["id"]),
        )
    }
    not_reobserved = sorted(known_before - observed)
    unchanged = sorted((observed & known_before) - changed_ids)
    new_params = [
        dict(r)
        for r in conn.execute(
            "SELECT p.id, p.operation_id, p.location, p.name FROM parameter p"
            " JOIN operation o ON o.id = p.operation_id WHERE p.engagement_id = ?"
            " AND p.first_seen_batch = ? AND o.first_seen_batch != ? ORDER BY p.operation_id,"
            " p.location, p.name",
            (eng.id, b["id"], b["id"]),
        )
    ]
    new_assets = [
        dict(r)
        for r in conn.execute(
            "SELECT id, identity_key FROM asset WHERE engagement_id = ? AND first_seen_batch = ?"
            " ORDER BY identity_key",
            (eng.id, b["id"]),
        )
    ]
    new_ifc = [
        dict(r)
        for r in conn.execute(
            "SELECT id, identity_key FROM interface WHERE engagement_id = ?"
            " AND first_seen_batch = ? ORDER BY identity_key",
            (eng.id, b["id"]),
        )
    ]
    change_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, obligation_id, status, reason, freshness_before FROM change_record"
            " WHERE engagement_id = ? AND import_batch_id = ? ORDER BY id",
            (eng.id, b["id"]),
        )
    ]
    ents = _entity_diff(conn, eng.id, b)
    material_ids = [c["version_id"] for c in changed + ents["changed"] if c["material"]]
    flagged = {c["obligation_id"] for c in change_rows}
    unconcluded = 0
    if material_ids:
        marks = ",".join("?" * len(material_ids))
        base = (
            "SELECT o.id, o.outcome, o.applicability FROM assessment_obligation o"
            " JOIN subject_version v ON v.subject_id = o.subject_id WHERE v.id IN "
        )
        sql = f"{base}({marks})"  # only '?' placeholders
        for r in conn.execute(sql, material_ids):
            if r["id"] not in flagged and not _concluded(r):
                unconcluded += 1

    def bounded(items: list[Any]) -> dict[str, Any]:
        return {"total": len(items), "items": items[:lim], "truncated": len(items) > lim}

    return {
        "batch": dict(b),
        "previous_batch": dict(prev) if prev else None,
        "operations": {
            "new": bounded([labels.get(i, {"id": i}) for i in new_ops]),
            "changed": bounded(changed),
            "reobserved_unchanged": {"total": len(unchanged)},
            "not_reobserved": bounded([labels.get(i, {"id": i}) for i in not_reobserved]),
        },
        "parameters": {"new_on_existing_operations": bounded(new_params)},
        "assets": {"new": bounded(new_assets)},
        "interfaces": {"new": bounded(new_ifc)},
        "entities": {k: bounded(v) for k, v in ents.items()},
        "staleness": {
            "change_records": bounded(change_rows),
            "affected_without_conclusion": unconcluded,
        },
        "definitions": {
            "material_change": list(MATERIAL_RULES),
            "not_material": list(NON_MATERIAL),
            "not_reobserved": "known before this import but absent from it; absence from a "
            "partial capture is not evidence of removal",
        },
        "untrusted_content": True,
    }
