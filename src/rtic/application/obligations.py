"""Assessment obligation engine (spec §8): packs, plans, lifecycle, attempts, review, coverage."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from rtic.application import paging, tasks
from rtic.application.context import ServiceContext
from rtic.authorization import scope_policy
from rtic.domain import cvss
from rtic.domain.clock import now_text, parse_text, parse_user_datetime, to_text, utcnow
from rtic.domain.enums import ActorKind, Decision, EngagementStatus, Permission, ScopeStatus
from rtic.domain.ids import is_id, new_id
from rtic.domain.obligations import (
    CONCLUSIVE,
    CURRENT_FRESHNESS,
    EXECUTION_TRANSITIONS,
    REASON_REQUIRED_FROM,
    REVIEW_TRANSITIONS,
    Applicability,
    Execution,
    Freshness,
    Outcome,
    Review,
)
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed
from rtic.evidence.quotes import MAX_QUOTE, MIN_QUOTE, QuoteCheck, check_quote
from rtic.evidence.redaction import Redactor, load_or_create_key
from rtic.methodology.packs import (
    EntityFacts,
    InterfaceFacts,
    OperationFacts,
    PackSpec,
    builtin_packs,
    evaluate,
    parse_pack,
)
from rtic.storage import repositories as repo

MAX_LIST = 200
MAX_REVIEW = 100

# ------------------------------------------------------------------ packs


def install_pack(ctx: ServiceContext, data: bytes) -> dict[str, Any]:
    ctx.require(Permission.SETUP, action="pack.install", subject_type="control_pack")
    ctx.require_whole_workspace(action="pack.install", subject_type="control_pack")
    try:
        spec, canonical, digest = parse_pack(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationFailed(f"invalid control pack: {exc}") from exc
    existing = ctx.conn.execute(
        "SELECT id, content_sha256 FROM control_pack WHERE pack_id = ? AND version = ?",
        (spec.pack_id, spec.version),
    ).fetchone()
    if existing is not None:
        if existing["content_sha256"] != digest:
            raise Conflict(
                f"pack {spec.pack_id}@{spec.version} is already installed with different content;"
                " publish a new version instead of changing an installed one"
            )
        return {"id": existing["id"], "pack": f"{spec.pack_id}@{spec.version}", "installed": False}
    pid = new_id("pck")
    with ctx.write() as conn:
        conn.execute(
            "INSERT INTO control_pack(id, workspace_id, pack_id, version, title, maturity,"
            " schema_version, content_sha256, content, installed_at, installed_by)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                pid,
                ctx.workspace.id,
                spec.pack_id,
                spec.version,
                spec.title,
                spec.maturity,
                spec.schema_version,
                digest,
                canonical,
                now_text(),
                ctx.actor.id,
            ),
        )
        for c in spec.controls:
            conn.execute(
                "INSERT INTO control_template(id, pack_row_id, control_id, title, objective,"
                " subject_type, expected_evidence, refs, applicability)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    new_id("ctl"),
                    pid,
                    c.control_id,
                    c.title,
                    c.objective,
                    c.subject,
                    json.dumps(c.expected_evidence),
                    json.dumps([r.model_dump() for r in c.references]),
                    c.applicability.model_dump_json(),
                ),
            )
        ctx.audit(
            action="pack.install",
            subject_type="control_pack",
            subject_id=pid,
            engagement_id=None,
            detail={
                "pack": spec.pack_id,
                "version": spec.version,
                "sha256": digest,
                "controls": len(spec.controls),
            },
        )
    return {
        "id": pid,
        "pack": f"{spec.pack_id}@{spec.version}",
        "installed": True,
        "controls": len(spec.controls),
        "maturity": spec.maturity,
    }


def install_builtin(ctx: ServiceContext, name: str) -> dict[str, Any]:
    packs = builtin_packs()
    matches = sorted(k for k in packs if k.startswith(f"{name}-") or k == f"{name}.json")
    if not matches:
        raise NotFound("no built-in pack with that name", available=sorted(packs))
    return install_pack(ctx, packs[matches[-1]])


def list_builtin(ctx: ServiceContext) -> list[dict[str, Any]]:
    """The packs that come with RTIC, and whether this exact version is installed."""
    have = {(p["pack_id"], p["version"]) for p in list_packs(ctx)}
    newest = {
        s.pack_id: s for _, s in ((k, parse_pack(v)[0]) for k, v in sorted(builtin_packs().items()))
    }
    return [
        {
            "pack_id": s.pack_id,
            "version": s.version,
            "title": s.title,
            "controls": len(s.controls),
            "installed": (s.pack_id, s.version) in have,
        }
        for s in newest.values()
    ]


def list_packs(ctx: ServiceContext) -> list[dict[str, Any]]:
    ctx.require(Permission.VIEW, action="pack.list", subject_type="control_pack")
    rows = ctx.conn.execute(
        "SELECT p.id, p.pack_id, p.version, p.title, p.maturity, p.content_sha256, p.installed_at,"
        " (SELECT count(*) FROM control_template t WHERE t.pack_row_id = p.id) AS controls"
        " FROM control_pack p ORDER BY p.pack_id, p.installed_at"
    ).fetchall()
    return [dict(r) for r in rows]


def resolve_pack(ctx: ServiceContext, ref: str) -> sqlite3.Row:
    row: sqlite3.Row | None
    if is_id(ref, "pck"):
        row = ctx.conn.execute("SELECT * FROM control_pack WHERE id = ?", (ref,)).fetchone()
    elif "@" in ref:
        pid, ver = ref.split("@", 1)
        row = ctx.conn.execute(
            "SELECT * FROM control_pack WHERE pack_id = ? AND version = ?", (pid, ver)
        ).fetchone()
    else:
        rows = ctx.conn.execute("SELECT * FROM control_pack WHERE pack_id = ?", (ref,)).fetchall()
        row = (
            max(rows, key=lambda r: tuple(int(x) for x in r["version"].split(".")))
            if rows
            else None
        )
    if row is None:
        raise NotFound("control pack not installed; run: rtic pack install <name>", pack=ref[:100])
    return row


def pack_clause(ctx: ServiceContext, ref: str) -> tuple[str, str]:
    """SQL for "this pack": a bare name means every installed version (ADR-0015)."""
    row = resolve_pack(ctx, ref)
    if "@" in ref or is_id(ref, "pck"):
        return "t.pack_row_id = ?", row["id"]
    return "t.pack_row_id IN (SELECT id FROM control_pack WHERE pack_id = ?)", row["pack_id"]


# ------------------------------------------------------------------ contexts


class CreateContext(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    label: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.:@/-]*$")
    environment: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=2000)


def create_context(ctx: ServiceContext, engagement_id: str, cmd: CreateContext) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP,
        action="context.create",
        subject_type="assessment_context",
        engagement_id=eng.id,
    )
    # Contexts describe roles and assumptions only. Scrub anything secret-shaped defensively.
    r = Redactor(load_or_create_key(ctx.paths.root))
    desc = r.scrub_unparsed(cmd.description)
    cid = new_id("ctx")
    try:
        with ctx.write() as conn:
            conn.execute(
                "INSERT INTO assessment_context(id, engagement_id, label, environment, description,"
                " created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (cid, eng.id, cmd.label, cmd.environment, desc, now_text(), ctx.actor.id),
            )
            ctx.audit(
                action="context.create",
                subject_type="assessment_context",
                subject_id=cid,
                engagement_id=eng.id,
                detail={"label": cmd.label, "redactions": r.summary()},
            )
    except sqlite3.IntegrityError as exc:
        raise Conflict("a context with this label already exists") from exc
    return {"id": cid, "label": cmd.label, "environment": cmd.environment, "description": desc}


def list_contexts(ctx: ServiceContext, engagement_id: str) -> list[dict[str, Any]]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW,
        action="context.list",
        subject_type="assessment_context",
        engagement_id=eng.id,
    )
    return [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT id, label, environment, description, created_at FROM assessment_context"
            " WHERE engagement_id = ? ORDER BY label",
            (eng.id,),
        )
    ]


def _context_ids(ctx: ServiceContext, eid: str, labels: list[str] | None) -> list[tuple[str, str]]:
    rows = ctx.conn.execute(
        "SELECT id, label FROM assessment_context WHERE engagement_id = ? ORDER BY label", (eid,)
    ).fetchall()
    by_label = {r["label"]: r["id"] for r in rows}
    if labels:
        missing = [lb for lb in labels if lb not in by_label]
        if missing:
            raise NotFound("unknown assessment context(s)", contexts=missing)
        return [(by_label[lb], lb) for lb in labels]
    if not by_label:
        created = create_context(
            ctx,
            eid,
            CreateContext(
                label="default",
                description="Unspecified role/context. Create explicit contexts "
                "(e.g. role:anonymous, role:user) for role-aware plans.",
            ),
        )
        return [(created["id"], "default")]
    return [(r["id"], r["label"]) for r in rows]


# ------------------------------------------------------------------ plan generation


@dataclass(frozen=True)
class PlanSubject:
    subject_type: str  # operation | interface | entity
    subject_id: str
    target: str  # what scope classification is asked about
    asset_id: bool  # target is an opaque asset identifier (cloud account), not a URL or host
    facts: OperationFacts | InterfaceFacts | EntityFacts


def plan_subjects(
    conn: sqlite3.Connection,
    eid: str,
    wants: set[str] | frozenset[str] = frozenset({"operation", "interface", "entity"}),
    only: set[str] | None = None,
) -> list[PlanSubject]:
    """Every subject of the wanted types with its scope target and applicability facts."""
    out: list[PlanSubject] = []
    if "operation" in wants:
        for op in conn.execute(
            "SELECT o.id, o.method, o.protocol, o.path, o.graphql_operation_type,"
            " i.scheme, i.port, a.identity_key AS host FROM operation o"
            " JOIN interface i ON i.id = o.interface_id JOIN asset a ON a.id = i.asset_id"
            " WHERE o.engagement_id = ? ORDER BY o.id",
            (eid,),
        ).fetchall():
            if only is not None and op["id"] not in only:
                continue
            port = f":{op['port']}" if op["port"] else ""
            params = tuple(
                (r[0], r[1])
                for r in conn.execute(
                    "SELECT location, name FROM parameter WHERE operation_id = ?", (op["id"],)
                )
            )
            out.append(
                PlanSubject(
                    "operation",
                    op["id"],
                    f"{op['scheme']}://{op['host']}{port}{op['path']}",
                    False,
                    OperationFacts(
                        method=op["method"],
                        protocol=op["protocol"],
                        path=op["path"],
                        graphql_operation_type=op["graphql_operation_type"],
                        parameters=params,
                    ),
                )
            )
    if "interface" in wants:
        for i in conn.execute(
            "SELECT i.id, i.kind, i.scheme, i.port, i.transport, i.service_name, i.tls, i.version,"
            " a.identity_key AS host FROM interface i JOIN asset a ON a.id = i.asset_id"
            " WHERE i.engagement_id = ? ORDER BY i.id",
            (eid,),
        ).fetchall():
            if only is not None and i["id"] not in only:
                continue
            web = i["kind"] == "web_origin"
            host = f"[{i['host'].strip('[]')}]" if ":" in i["host"].strip("[]") else i["host"]
            port = f":{i['port']}" if i["port"] else ""
            out.append(
                PlanSubject(
                    "interface",
                    i["id"],
                    f"{i['scheme']}://{host}{port}/" if web else f"{host}{port}",
                    False,
                    InterfaceFacts(
                        kind=i["kind"],
                        transport=i["transport"] or "tcp",
                        port=i["port"] if i["port"] else (443 if i["scheme"] == "https" else 80),
                        service_name=i["scheme"] if web else i["service_name"],
                        tls=bool(i["tls"]) if i["tls"] is not None else i["scheme"] == "https",
                        version_known=bool(i["version"]),
                    ),
                )
            )
    if "entity" in wants:
        for e in conn.execute(
            "SELECT e.id, e.kind, e.object_type, e.attributes, a.kind AS asset_kind,"
            " a.identity_key AS asset_key FROM entity e JOIN asset a ON a.id = e.asset_id"
            " WHERE e.engagement_id = ? ORDER BY e.id",
            (eid,),
        ).fetchall():
            if only is not None and e["id"] not in only:
                continue
            attrs = json.loads(e["attributes"])
            out.append(
                PlanSubject(
                    "entity",
                    e["id"],
                    e["asset_key"],
                    e["asset_kind"] == "cloud_account",
                    EntityFacts(
                        kind=e["kind"],
                        object_type=e["object_type"],
                        flags=tuple(
                            sorted(
                                (str(k), v)
                                for k, v in attrs.items()
                                if v is None or isinstance(v, bool)
                            )
                        ),
                    ),
                )
            )
    return out


def generate_plan(
    ctx: ServiceContext,
    engagement_id: str,
    pack_ref: str,
    *,
    contexts: list[str] | None = None,
    dry_run: bool = False,
    reassess: bool = False,
) -> dict[str, Any]:
    """Create reviewable obligations for in-scope subjects. Never overwrites existing ones.

    Work planned under another version of the same pack is kept, not duplicated. ``reassess``
    creates the new version's obligations next to it (ADR-0015)."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP,
        action="plan.generate",
        subject_type="assessment_obligation",
        engagement_id=eng.id,
    )
    scope = repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.APPROVED)
    if scope is None:
        raise ValidationFailed(
            "no approved scope: unapproved scopes do not authorize assessment plans"
        )
    now = utcnow()
    problems = []
    if eng.status is EngagementStatus.CLOSED:
        problems.append("engagement is closed")
    if scope.expires_at is not None and now >= parse_text(scope.expires_at):
        problems.append(f"scope authorization expired at {scope.expires_at}")
    if scope.effective_from is not None and now < parse_text(scope.effective_from):
        problems.append(f"scope is not effective until {scope.effective_from}")
    if problems:
        raise ValidationFailed("no new assessment plans: " + "; ".join(problems), problems=problems)
    pack = resolve_pack(ctx, pack_ref)
    spec = PackSpec.model_validate_json(pack["content"])
    templates = {
        r["control_id"]: r["id"]
        for r in ctx.conn.execute(
            "SELECT id, control_id FROM control_template WHERE pack_row_id = ?", (pack["id"],)
        )
    }
    ctx_ids = _context_ids(ctx, eng.id, contexts)
    # The same control in another version of this pack is the same work (ADR-0015).
    existing = {
        (r["control_id"], r["subject_id"], r["context_id"]): r
        for r in ctx.conn.execute(
            "SELECT t.control_id, o.subject_id, o.context_id, t.pack_row_id, t.objective,"
            " t.expected_evidence"
            " FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
            " JOIN control_pack p ON p.id = t.pack_row_id"
            " WHERE o.engagement_id = ? AND p.pack_id = ? AND (NOT ? OR p.id = ?)",
            (eng.id, spec.pack_id, reassess, pack["id"]),
        )
    }
    changed: set[str] = set()
    wants: set[str] = {c.subject for c in spec.controls}
    subjects = plan_subjects(ctx.conn, eng.id, wants)
    counted = Counter(sub.subject_type for sub in subjects)

    summary: dict[str, Any] = {
        "pack": f"{spec.pack_id}@{spec.version}",
        "pack_maturity": spec.maturity,
        "scope_version_no": scope.version_no,
        "contexts": [lb for _, lb in ctx_ids],
        "operations_considered": counted["operation"],
        "interfaces_considered": counted["interface"],
        "entities_considered": counted["entity"],
        "operations_excluded": {},
        "created": 0,
        "already_existing": 0,
        "kept_from_other_versions": 0,
        "kept_with_changed_objective": [],
        "by_applicability": {a.value: 0 for a in Applicability},
        "dry_run": dry_run,
    }
    excluded: dict[str, int] = {}
    created_rows: list[tuple[Any, ...]] = []
    events: list[tuple[Any, ...]] = []
    stamp = now_text()
    for sub in subjects:
        subject_type, subject_id, facts = sub.subject_type, sub.subject_id, sub.facts
        decision = scope_policy.classify(
            engagement_id=eng.id,
            engagement_status=eng.status,
            scope=scope,
            target=sub.target,
            asset_id=sub.asset_id,
            now=now,
        )
        if decision.decision is not Decision.ALLOW:
            prefix = "scope" if subject_type == "operation" else f"{subject_type}-scope"
            key = f"{prefix}:{decision.decision.value}"
            excluded[key] = excluded.get(key, 0) + 1
            continue
        for control in spec.controls:
            if control.subject != subject_type or not control.concerns(facts):
                continue
            result, because = evaluate(control.applicability, facts)
            for cid, _label in ctx_ids:
                have = existing.get((control.control_id, subject_id, cid))
                if have is not None:
                    summary["already_existing"] += 1
                    if have["pack_row_id"] != pack["id"]:
                        summary["kept_from_other_versions"] += 1
                        if (have["objective"], json.loads(have["expected_evidence"])) != (
                            control.objective,
                            control.expected_evidence,
                        ):
                            changed.add(control.control_id)
                    continue
                oid = new_id("obl")
                created_rows.append(
                    (
                        oid,
                        eng.id,
                        templates[control.control_id],
                        subject_type,
                        subject_id,
                        cid,
                        result,
                        because,
                        because if result == "not_applicable" else "",
                        scope.id,
                        stamp,
                        ctx.actor.id,
                        stamp,
                        _latest_version(ctx, subject_id),
                    )
                )
                events.append(
                    (
                        eng.id,
                        oid,
                        "applicability",
                        None,
                        result,
                        f"template {control.control_id}: {because}",
                        ctx.actor.id,
                        stamp,
                    )
                )
                summary["created"] += 1
                summary["by_applicability"][result] += 1
    summary["operations_excluded"] = excluded
    summary["kept_with_changed_objective"] = sorted(changed)
    if dry_run or not created_rows:
        return summary
    with ctx.write() as conn:
        conn.executemany(
            "INSERT INTO assessment_obligation(id, engagement_id, template_id, subject_type,"
            " subject_id, context_id, applicability, applicability_rationale, na_reason,"
            " scope_version_id, created_at, created_by, updated_at, subject_version_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            created_rows,
        )
        conn.executemany(
            "INSERT INTO obligation_event(engagement_id, obligation_id, dimension, from_value,"
            " to_value, reason, actor_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            events,
        )
        ctx.audit(
            action="plan.generate",
            subject_type="assessment_obligation",
            subject_id=None,
            engagement_id=eng.id,
            detail={
                k: summary[k]
                for k in (
                    "pack",
                    "created",
                    "already_existing",
                    "kept_from_other_versions",
                    "by_applicability",
                    "operations_excluded",
                )
            },
        )
    return summary


# ------------------------------------------------------------------ queries

_APPLICABLE = "o.applicability = 'applicable'"
_COMPLETED = _APPLICABLE + " AND o.execution = 'completed'"
_EVIDENCED = (
    "EXISTS (SELECT 1 FROM attempt_evidence ae WHERE ae.attempt_id = o.deciding_attempt_id)"
)
# Named sets matching the coverage counts exactly, so every displayed number can link to the
# records behind it. Keep in step with coverage() below (test_coverage_sets_match_counts).
COVERAGE_SETS = {
    "applicable": _APPLICABLE,
    "completed": _COMPLETED,
    "reviewed": _COMPLETED + " AND o.freshness IN ('current', 'retested')"
    " AND o.review = 'accepted' AND o.outcome IN ('no_issue_observed', 'issue_observed')"
    " AND " + _EVIDENCED,
    "incomplete": _APPLICABLE + " AND o.execution != 'completed'",
    "completed_unreviewed": _COMPLETED + " AND o.review != 'accepted'",
    "completed_without_evidence": _COMPLETED + " AND NOT " + _EVIDENCED,
    "blocked": _APPLICABLE + " AND o.execution = 'blocked'",
    "cancelled": _APPLICABLE + " AND o.execution = 'cancelled'",
    "stale": _APPLICABLE + " AND o.freshness IN ('stale', 'needs_retest')",
    "inconclusive": _COMPLETED + " AND o.outcome = 'inconclusive'",
    "issue_observed": _COMPLETED + " AND o.outcome = 'issue_observed'",
    "no_issue_observed": _COMPLETED + " AND o.outcome = 'no_issue_observed'",
    "unknown_applicability": "o.applicability = 'unknown'",
    "not_applicable": "o.applicability = 'not_applicable'",
}

# One partition of all obligations, first match wins: each obligation has exactly one state, so
# the parts of a chart add up to the whole. "reviewed" equals COVERAGE_SETS["reviewed"].
STATE_SQL = (
    "CASE WHEN o.applicability = 'not_applicable' THEN 'not_applicable'"
    " WHEN o.applicability = 'unknown' THEN 'unknown'"
    " WHEN o.freshness IN ('stale', 'needs_retest') THEN 'stale'"
    f" WHEN {COVERAGE_SETS['reviewed']} THEN 'reviewed'"
    " WHEN o.execution = 'completed' THEN 'concluded'"
    " WHEN o.execution = 'blocked' THEN 'blocked' ELSE 'open' END"
)
STATE_DEFINITIONS = {
    "reviewed": {
        "label": "Reviewed",
        "meaning": "A current, conclusive result with evidence, accepted by a human reviewer.",
    },
    "concluded": {
        "label": "Not yet accepted",
        "meaning": "A result is recorded, but it is unreviewed, disputed, inconclusive or has no"
        " evidence.",
    },
    "stale": {
        "label": "Stale",
        "meaning": "Something material changed since the result; it needs triage or a retest.",
    },
    "blocked": {"label": "Blocked", "meaning": "Work cannot continue; the blocker is recorded."},
    "open": {
        "label": "Not done",
        "meaning": "Applicable, with no result: not assessed, planned, in progress or cancelled.",
    },
    "unknown": {
        "label": "Applicability unknown",
        "meaning": "Nobody has decided yet whether this control applies.",
    },
    "not_applicable": {
        "label": "Not applicable",
        "meaning": "Decided not to apply, with a recorded reason.",
    },
}
STATES = tuple(STATE_DEFINITIONS)
_SUBJECT_LABEL = (
    "CASE o.subject_type WHEN 'operation' THEN op.method || ' ' || op.path"
    " WHEN 'interface' THEN si.identity_key ELSE en.object_type || ' ' || en.name END"
)
OBL_FROM = (
    "FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
    " JOIN control_pack p ON p.id = t.pack_row_id"
    " JOIN assessment_context c ON c.id = o.context_id"
    " LEFT JOIN operation op ON op.id = o.subject_id"
    " LEFT JOIN interface si ON si.id = o.subject_id"
    " LEFT JOIN interface oi ON oi.id = op.interface_id"
    " LEFT JOIN entity en ON en.id = o.subject_id"
)
_OBL_SELECT = (
    "SELECT o.*, " + STATE_SQL + " AS state,"  # noqa: S608 - constant fragments only
    " t.control_id, t.title AS control_title, p.pack_id, p.version AS pack_version,"
    " c.label AS context, op.method, op.path, op.protocol, op.graphql_operation_name,"
    " si.identity_key AS interface_key, si.kind AS interface_kind, si.service_name,"
    " si.product AS service_product, si.version AS service_version,"
    " en.kind AS entity_kind, en.object_type AS entity_type, en.identity_key AS entity_key, "
    + _SUBJECT_LABEL
    + " AS subject_label,"
    " (SELECT count(*) FROM attempt a WHERE a.obligation_id = o.id AND a.status = 'recorded')"
    " AS attempts,"
    " (SELECT count(*) FROM attempt_evidence ae WHERE ae.attempt_id = o.deciding_attempt_id)"
    " AS evidence_count " + OBL_FROM
)
OBL_SORTS = {
    "id": "o.id",
    "control": "t.control_id",
    "subject": f"coalesce({_SUBJECT_LABEL}, '')",
    "priority": "o.priority",
    "updated": "o.updated_at",
}


def state_counts(ctx: ServiceContext, eid: str) -> dict[str, int]:
    """How many checks are in each state. Every state is present."""
    rows = ctx.conn.execute(
        "SELECT " + STATE_SQL + " AS state, count(*) FROM assessment_obligation o"  # noqa: S608
        " WHERE o.engagement_id = ? GROUP BY 1",
        (eid,),
    )
    return {**dict.fromkeys(STATES, 0), **{r[0]: r[1] for r in rows}}


def accepted_results(ctx: ServiceContext, eid: str, limit: int) -> tuple[int, list[dict[str, Any]]]:
    """Current results that a reviewer accepted, observed issues first, then the newest."""
    rows = ctx.conn.execute(
        "SELECT x.*, a.not_tried FROM (" + _OBL_SELECT + " WHERE o.engagement_id = ?) x"  # noqa: S608
        " JOIN attempt a ON a.id = x.deciding_attempt_id WHERE x.state = 'reviewed'"
        " ORDER BY x.outcome != 'issue_observed', x.updated_at DESC, x.id LIMIT ?",
        (eid, limit),
    )
    return state_counts(ctx, eid)["reviewed"], [dict(r) for r in rows]


_FILTERS = {
    "applicability": Applicability,
    "execution": Execution,
    "outcome": Outcome,
    "review": Review,
}


def obligation_where(
    *,
    filters: dict[str, str] | None = None,
    coverage_set: str | None = None,
    state: str | None = None,
    control_id: str | None = None,
    subject_id: str | None = None,
    asset_id: str | None = None,
    freshness: str | None = None,
) -> tuple[list[str], list[Any]]:
    """Conditions on OBL_FROM and their bound values. Refuses what no list could show."""
    clauses: list[str] = []
    params: list[Any] = []
    for key, value in (filters or {}).items():
        if key not in _FILTERS:
            raise ValidationFailed(f"unknown filter {key!r}")
        try:
            _FILTERS[key](value)
        except ValueError as exc:
            raise ValidationFailed(f"invalid {key} value {value!r}") from exc
        clauses.append(f"o.{key} = ?")
        params.append(value)
    if freshness:
        clauses.append("o.freshness = ?")
        params.append(freshness)
    if coverage_set:
        if coverage_set not in COVERAGE_SETS:
            raise ValidationFailed("unknown coverage set", supported=sorted(COVERAGE_SETS))
        clauses.append("(" + COVERAGE_SETS[coverage_set] + ")")
    if state:
        if state not in STATE_DEFINITIONS:
            raise ValidationFailed("unknown state", supported=list(STATES))
        clauses.append(STATE_SQL + " = ?")
        params.append(state)
    if asset_id:
        clauses.append("COALESCE(si.asset_id, oi.asset_id, en.asset_id) = ?")
        params.append(asset_id)
    if control_id:
        clauses.append("t.control_id = ?")
        params.append(control_id)
    if subject_id:
        clauses.append("o.subject_id = ?")
        params.append(subject_id)
    return clauses, params


def list_obligations(
    ctx: ServiceContext,
    engagement_id: str,
    *,
    filters: dict[str, str] | None = None,
    coverage_set: str | None = None,
    state: str | None = None,
    control_id: str | None = None,
    subject_id: str | None = None,
    asset_id: str | None = None,
    freshness: str | None = None,
    sort: str | None = None,
    after: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW,
        action="obligation.list",
        subject_type="assessment_obligation",
        engagement_id=eng.id,
    )
    clauses, params = obligation_where(
        filters=filters,
        coverage_set=coverage_set,
        state=state,
        control_id=control_id,
        subject_id=subject_id,
        asset_id=asset_id,
        freshness=freshness,
    )
    clauses.insert(0, "o.engagement_id = ?")
    params.insert(0, eng.id)
    position, ordering = paging.clauses(*paging.order(sort, OBL_SORTS, "id"), "o.id", OBL_FROM)
    if after:
        clauses.append(position)
        params += [after, eng.id]
    lim = max(1, min(limit, MAX_LIST))
    rows = ctx.conn.execute(
        _OBL_SELECT + " WHERE " + " AND ".join(clauses) + ordering + " LIMIT ?",
        (*params, lim + 1),
    ).fetchall()
    items = [dict(r) for r in rows[:lim]]
    return {
        "items": items,
        "next_cursor": items[-1]["id"] if len(rows) > lim else None,
        "limit": lim,
    }


def load_obligation(ctx: ServiceContext, eid: str, oid: str) -> dict[str, Any]:
    row = ctx.conn.execute(
        _OBL_SELECT + " WHERE o.id = ? AND o.engagement_id = ?", (oid, eid)
    ).fetchone()
    if row is None:
        raise NotFound("obligation not found")
    return dict(row)


def get_obligation(ctx: ServiceContext, engagement_id: str, obligation_id: str) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW,
        action="obligation.get",
        subject_type="assessment_obligation",
        engagement_id=eng.id,
    )
    ob = load_obligation(ctx, eng.id, obligation_id)
    ob["history"] = [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT seq, dimension, from_value, to_value, reason, attempt_id, actor_id, created_at"
            " FROM obligation_event WHERE obligation_id = ? ORDER BY seq LIMIT 500",
            (ob["id"],),
        )
    ]
    ob["attempt_records"] = [
        {
            **dict(r),
            "evidence": [
                e[0]
                for e in ctx.conn.execute(
                    "SELECT evidence_id FROM attempt_evidence WHERE attempt_id = ? ORDER BY 1",
                    (r["id"],),
                )
            ],
        }
        for r in ctx.conn.execute(
            "SELECT id, status, source, outcome, performed_at, summary, conditions, limitations,"
            " not_tried,"
            " accepted_from, is_retest, subject_version_id, created_at, created_by FROM attempt"
            " WHERE obligation_id = ? ORDER BY created_at, id",
            (ob["id"],),
        )
    ]
    for a in ob["attempt_records"]:
        a["evidence_use"] = evidence_use(ctx, a["id"])
        a["warnings"] = attempt_warnings(a, a["evidence_use"])
    ob["change_records"] = [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT id, cause_type, cause_id, reason, status, detected_at, decided_at,"
            " decision_note, resolved_by_attempt FROM change_record WHERE obligation_id = ?"
            " ORDER BY detected_at, id LIMIT 100",
            (ob["id"],),
        )
    ]
    tpl = ctx.conn.execute(
        "SELECT objective, expected_evidence, refs FROM control_template WHERE id = ?",
        (ob["template_id"],),
    ).fetchone()
    ob["objective"] = tpl["objective"]
    ob["expected_evidence"] = json.loads(tpl["expected_evidence"])
    ob["references"] = json.loads(tpl["refs"])
    ob["note"] = (
        "A no_issue_observed outcome means no issue was observed under the recorded "
        "conditions; it does not mean the subject is secure."
    )
    return ob


# ------------------------------------------------------------------ transitions


def _update(
    ctx: ServiceContext,
    ob: dict[str, Any],
    expected_row_version: int,
    changes: dict[str, Any],
    reason: str,
    attempt_id: str | None = None,
) -> None:
    """Apply dimension changes with optimistic concurrency and history (inside a transaction)."""
    sets = ", ".join(f"{k} = ?" for k in changes)
    try:
        cur = ctx.conn.execute(
            f"UPDATE assessment_obligation SET {sets}, updated_at = ?,"  # noqa: S608
            " row_version = row_version + 1 WHERE id = ? AND engagement_id = ? AND row_version = ?",
            (*changes.values(), now_text(), ob["id"], ob["engagement_id"], expected_row_version),
        )
    except sqlite3.IntegrityError as exc:
        raise InvalidTransition(f"obligation invariant violated: {exc}") from exc
    if cur.rowcount != 1:
        raise Conflict(
            "obligation changed concurrently; reload and retry",
            expected_row_version=expected_row_version,
            current_row_version=ob["row_version"],
        )
    stamp = now_text()
    for dim in ("applicability", "execution", "outcome", "review", "freshness"):
        if dim in changes and changes[dim] != ob[dim]:
            ctx.conn.execute(
                "INSERT INTO obligation_event(engagement_id, obligation_id, dimension, from_value,"
                " to_value, reason, attempt_id, actor_id, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ob["engagement_id"],
                    ob["id"],
                    dim,
                    ob[dim],
                    changes[dim],
                    reason[:2000],
                    attempt_id,
                    ctx.actor.id,
                    stamp,
                ),
            )


def set_applicability(
    ctx: ServiceContext,
    engagement_id: str,
    obligation_id: str,
    value: str,
    reason: str,
    expected_row_version: int,
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT,
        action="obligation.set_applicability",
        subject_type="assessment_obligation",
        subject_id=obligation_id,
        engagement_id=eng.id,
    )
    try:
        target = Applicability(value)
    except ValueError as exc:
        raise ValidationFailed(f"invalid applicability {value!r}") from exc
    reason = reason.strip()
    if not reason:
        raise ValidationFailed("a reason is required to change applicability")
    reason = ctx.scrub(reason)
    ob = load_obligation(ctx, eng.id, obligation_id)
    changes: dict[str, Any] = {
        "applicability": target.value,
        "applicability_source": "human",
        "applicability_rationale": reason,
        "na_reason": reason if target is Applicability.NOT_APPLICABLE else "",
    }
    if ob["review"] != Review.UNREVIEWED.value:
        changes["review"] = Review.UNREVIEWED.value  # a changed decision needs fresh review
    with ctx.write():
        _update(ctx, ob, expected_row_version, changes, reason)
        ctx.audit(
            action="obligation.set_applicability",
            subject_type="assessment_obligation",
            subject_id=ob["id"],
            engagement_id=eng.id,
            detail={"from": ob["applicability"], "to": target.value},
        )
    return load_obligation(ctx, eng.id, ob["id"])


def set_execution(
    ctx: ServiceContext,
    engagement_id: str,
    obligation_id: str,
    value: str,
    expected_row_version: int,
    *,
    reason: str = "",
    blocker: str = "",
    next_review_at: str | None = None,
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT,
        action="obligation.set_execution",
        subject_type="assessment_obligation",
        subject_id=obligation_id,
        engagement_id=eng.id,
    )
    try:
        target = Execution(value)
    except ValueError as exc:
        raise ValidationFailed(f"invalid execution state {value!r}") from exc
    ob = load_obligation(ctx, eng.id, obligation_id)
    current = Execution(ob["execution"])
    if target is Execution.COMPLETED:
        raise InvalidTransition(
            "completion is recorded by an attempt (rtic obligation attempt), not by a status change"
        )
    if target not in EXECUTION_TRANSITIONS[current]:
        raise InvalidTransition(f"execution cannot move from '{current}' to '{target}'")
    if current in REASON_REQUIRED_FROM and not reason.strip():
        raise ValidationFailed(f"leaving '{current}' requires a reason")
    if target is Execution.BLOCKED and not blocker.strip():
        raise ValidationFailed("blocked requires a blocker description")
    reason, blocker = ctx.scrub(reason), ctx.scrub(blocker)
    changes: dict[str, Any] = {"execution": target.value}
    if target is Execution.BLOCKED:
        changes["blocker"] = blocker.strip()[:2000]
        changes["next_review_at"] = (
            to_text(parse_user_datetime(next_review_at)) if next_review_at else None
        )
    elif current is Execution.BLOCKED:
        changes["blocker"] = ""
        changes["next_review_at"] = None
    if current is Execution.COMPLETED:
        # Reopening keeps the attempt history but the conclusion is no longer final.
        changes["outcome"] = Outcome.UNSET.value
        changes["deciding_attempt_id"] = None
        changes["review"] = Review.UNREVIEWED.value
    with ctx.write():
        _update(ctx, ob, expected_row_version, changes, reason or blocker)
        ctx.audit(
            action="obligation.set_execution",
            subject_type="assessment_obligation",
            subject_id=ob["id"],
            engagement_id=eng.id,
            detail={"from": current.value, "to": target.value},
        )
    return load_obligation(ctx, eng.id, ob["id"])


class EvidenceUse(BaseModel):
    """What one piece of evidence is for, and the words in it that show the result."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    evidence_id: str = Field(max_length=64)
    role: Literal["proof", "baseline", "context"] | None = None
    quote: str | None = Field(default=None, min_length=MIN_QUOTE, max_length=MAX_QUOTE)


class AttemptInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    outcome: Outcome
    summary: str = Field(min_length=1, max_length=10_000)
    conditions: str = Field(default="", max_length=10_000)
    limitations: str = Field(default="", max_length=10_000)
    not_tried: str = Field(default="", max_length=10_000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    evidence: list[EvidenceUse] = Field(default_factory=list, max_length=100)
    performed_at: str | None = None
    retest: bool = False
    client_key: str | None = Field(default=None, min_length=1, max_length=100)


def _check_evidence(ctx: ServiceContext, eid: str, ids: list[str]) -> list[str]:
    clean = sorted(set(ids))
    for evd in clean:
        if (
            not is_id(evd, "evd")
            or ctx.conn.execute(
                "SELECT 1 FROM evidence_artifact WHERE id = ? AND engagement_id = ?", (evd, eid)
            ).fetchone()
            is None
        ):
            raise NotFound("evidence not found in this engagement", evidence_id=evd[:64])
    return clean


def _evidence_use(ctx: ServiceContext, eid: str, a: AttemptInput) -> list[EvidenceUse]:
    """The evidence of an attempt, each piece once. A quote that is not there is refused."""
    use = {u.evidence_id: u for u in a.evidence}
    if len(use) != len(a.evidence):
        raise ValidationFailed("the same evidence is listed twice; give each piece one role")
    for evd in a.evidence_ids:
        use.setdefault(evd, EvidenceUse(evidence_id=evd))
    out = []
    for evd in _check_evidence(ctx, eid, list(use)):
        u = use[evd]
        if u.quote:
            u = u.model_copy(update={"quote": ctx.scrub(u.quote)})
            if _quote_check(ctx, evd, str(u.quote)) == "not_found":
                raise ValidationFailed(
                    "quote not found in the evidence; copy the exact words from get_record or the"
                    " evidence view, or leave the quote out",
                    evidence_id=evd,
                )
        out.append(u)
    return out


def _quote_check(ctx: ServiceContext, evidence_id: str, quote: str) -> QuoteCheck:
    row = ctx.conn.execute(
        "SELECT content, truncated FROM evidence_artifact WHERE id = ?", (evidence_id,)
    ).fetchone()
    return check_quote(quote, row["content"], truncated=bool(row["truncated"]))


def evidence_use(ctx: ServiceContext, attempt_id: str) -> list[dict[str, Any]]:
    """Roles and quotes of an attempt. Quotes are compared again on every read."""
    use = [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT evidence_id, role, quote FROM attempt_evidence WHERE attempt_id = ?"
            " ORDER BY evidence_id",
            (attempt_id,),
        )
    ]
    baselines = [u["evidence_id"] for u in use if u["role"] == "baseline"]
    for u in use:
        quote = u["quote"]
        u["quote_check"] = _quote_check(ctx, u["evidence_id"], quote) if quote else None
        u["in_baseline"] = bool(quote and u["role"] != "baseline") and any(
            _quote_check(ctx, b, quote) == "matched" for b in baselines
        )
    return use


_WARNINGS = {
    "quote_not_found": "A quote is not in the evidence it names.",
    "quote_not_checked": "A quote could not be compared: the evidence was cut at the size limit, or"
    " the quote held a secret.",
    "quote_in_baseline": "The quoted words are also in the baseline, so they do not show a"
    " difference.",
    "no_proof": "No evidence is marked as the proof of this issue.",
    "proof_without_baseline": "The proof has no baseline: nothing shows what the normal result"
    " looks like.",
    "no_conditions": "The conditions are missing: as whom, from where and with what data.",
    "not_tried_unknown": "It does not say what was not tried.",
}


def attempt_warnings(attempt: dict[str, Any], use: list[dict[str, Any]]) -> list[dict[str, str]]:
    """What a reviewer should look at twice. A warning never blocks and never decides."""
    checks = {u["quote_check"] for u in use}
    roles = {u["role"] for u in use}
    found = [c for c in ("not_found", "not_checked") if c in checks]
    codes = [f"quote_{c}" for c in found]
    if any(u["in_baseline"] for u in use):
        codes.append("quote_in_baseline")
    if attempt["not_tried"] is not None:  # older attempts were never asked for the rest
        if attempt["outcome"] == Outcome.ISSUE_OBSERVED.value:
            if "proof" not in roles:
                codes.append("no_proof")
            elif "baseline" not in roles:
                codes.append("proof_without_baseline")
        elif attempt["outcome"] == Outcome.NO_ISSUE_OBSERVED.value:
            if not attempt["conditions"]:
                codes.append("no_conditions")
            if not attempt["not_tried"]:
                codes.append("not_tried_unknown")
    return [{"code": c, "message": _WARNINGS[c]} for c in codes]


def warnings_of(ctx: ServiceContext, attempt_id: str) -> list[dict[str, str]]:
    row = ctx.conn.execute(
        "SELECT outcome, conditions, not_tried FROM attempt WHERE id = ?", (attempt_id,)
    ).fetchone()
    return attempt_warnings(dict(row), evidence_use(ctx, attempt_id))


def _insert_attempt(
    ctx: ServiceContext,
    eid: str,
    oid: str,
    a: AttemptInput,
    *,
    status: str,
    source: str,
    accepted_from: str | None = None,
) -> str:
    if a.outcome is Outcome.UNSET:
        raise ValidationFailed("an attempt must state its outcome")
    evidence = _evidence_use(ctx, eid, a)
    performed = to_text(parse_user_datetime(a.performed_at)) if a.performed_at else now_text()
    r = Redactor(load_or_create_key(ctx.paths.root))
    aid = new_id("att")
    ctx.conn.execute(
        "INSERT INTO attempt(id, engagement_id, obligation_id, status, source, outcome,"
        " performed_at, summary, conditions, limitations, accepted_from, is_retest, created_at,"
        " created_by, client_key, subject_version_id, not_tried)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            aid,
            eid,
            oid,
            status,
            source,
            a.outcome.value,
            performed,
            r.scrub_unparsed(a.summary),
            r.scrub_unparsed(a.conditions),
            r.scrub_unparsed(a.limitations),
            accepted_from,
            int(a.retest),
            now_text(),
            ctx.actor.id,
            a.client_key if status == "proposed" else None,
            _latest_version(ctx, _subject_of(ctx, oid)),
            r.scrub_unparsed(a.not_tried),
        ),
    )
    ctx.conn.executemany(
        "INSERT INTO attempt_evidence(engagement_id, attempt_id, evidence_id, role, quote)"
        " VALUES (?, ?, ?, ?, ?)",
        [(eid, aid, u.evidence_id, u.role, u.quote) for u in evidence],
    )
    return aid


def record_attempt(
    ctx: ServiceContext,
    engagement_id: str,
    obligation_id: str,
    a: AttemptInput,
    expected_row_version: int,
) -> dict[str, Any]:
    """Human operator records performed work. Sets outcome and completes the obligation."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT,
        action="attempt.record",
        subject_type="attempt",
        subject_id=obligation_id,
        engagement_id=eng.id,
    )
    ob = load_obligation(ctx, eng.id, obligation_id)
    _check_attemptable(ob)
    a = _as_retest_if_stale(ob, a)
    with ctx.write():
        aid = _insert_attempt(ctx, eng.id, ob["id"], a, status="recorded", source="operator")
        _apply_attempt(ctx, ob, aid, a, expected_row_version)
        ctx.audit(
            action="attempt.record",
            subject_type="attempt",
            subject_id=aid,
            engagement_id=eng.id,
            detail={
                "obligation_id": ob["id"],
                "outcome": a.outcome.value,
                "evidence": len({*a.evidence_ids, *(u.evidence_id for u in a.evidence)}),
                "retest": a.retest,
            },
        )
    return {**load_obligation(ctx, eng.id, ob["id"]), "warnings": warnings_of(ctx, aid)}


def _check_attemptable(ob: dict[str, Any]) -> None:
    if ob["applicability"] == Applicability.NOT_APPLICABLE.value:
        raise InvalidTransition("obligation is not applicable; change applicability first")
    if ob["execution"] == Execution.CANCELLED.value:
        raise InvalidTransition("obligation is cancelled; reopen it first")


def _apply_attempt(
    ctx: ServiceContext, ob: dict[str, Any], aid: str, a: AttemptInput, expected_row_version: int
) -> None:
    changes: dict[str, Any] = {
        "execution": Execution.COMPLETED.value,
        "outcome": a.outcome.value,
        "deciding_attempt_id": aid,
        "review": Review.UNREVIEWED.value,
        "blocker": "",
        "next_review_at": None,
    }
    version = _latest_version(ctx, ob["subject_id"])
    if version is not None:
        changes["subject_version_id"] = version
    if a.retest:
        changes["freshness"] = "retested"
    _update(
        ctx, ob, expected_row_version, changes, f"attempt {aid}: {a.outcome.value}", attempt_id=aid
    )
    if a.retest:
        _resolve_changes(ctx, ob["engagement_id"], ob["id"], aid)


STALE_FRESHNESS = frozenset({"stale", "needs_retest"})


def _as_retest_if_stale(ob: dict[str, Any], a: AttemptInput) -> AttemptInput:
    """An attempt on a stale conclusion is a retest by definition: a new attempt, not a rewrite."""
    if ob["freshness"] in STALE_FRESHNESS and not a.retest:
        return a.model_copy(update={"retest": True})
    return a


def _latest_version(ctx: ServiceContext, subject_id: str) -> str | None:
    row = ctx.conn.execute(
        "SELECT id FROM subject_version WHERE subject_id = ? ORDER BY version_no DESC LIMIT 1",
        (subject_id,),
    ).fetchone()
    return str(row[0]) if row else None


def _subject_of(ctx: ServiceContext, obligation_id: str) -> str:
    row = ctx.conn.execute(
        "SELECT subject_id FROM assessment_obligation WHERE id = ?", (obligation_id,)
    ).fetchone()
    return str(row[0]) if row else ""


def _resolve_changes(ctx: ServiceContext, eid: str, obligation_id: str, attempt_id: str) -> int:
    """A retest attempt resolves every outstanding change record (inside a transaction)."""
    cur = ctx.conn.execute(
        "UPDATE change_record SET status = 'resolved', resolved_by_attempt = ?, decided_at = ?,"
        " decided_by = ?, row_version = row_version + 1"
        " WHERE engagement_id = ? AND obligation_id = ? AND status IN ('open', 'confirmed')",
        (attempt_id, now_text(), ctx.actor.id, eid, obligation_id),
    )
    tasks.close_for_subject(
        ctx, eid, kind="triage_change", subject_id=obligation_id, note=f"resolved by {attempt_id}"
    )
    return int(cur.rowcount)


def submit_attempt_proposal(
    ctx: ServiceContext, engagement_id: str, obligation_id: str, a: AttemptInput
) -> dict[str, Any]:
    """Draft contribution (e.g. from an AI client). Changes nothing until a human accepts it."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.DRAFT,
        action="attempt.propose",
        subject_type="attempt",
        subject_id=obligation_id,
        engagement_id=eng.id,
    )
    ob = load_obligation(ctx, eng.id, obligation_id)
    if a.client_key:
        prior = ctx.conn.execute(
            "SELECT id FROM attempt WHERE engagement_id = ? AND created_by = ? AND client_key = ?",
            (eng.id, ctx.actor.id, a.client_key),
        ).fetchone()
        if prior:
            return {
                "attempt_id": prior["id"],
                "status": "proposed",
                "obligation_id": ob["id"],
                "duplicate": True,
                "note": "Proposal already recorded for this client_key.",
            }
    _check_attemptable(ob)
    source = "ai_suggestion" if ctx.actor.kind is ActorKind.AGENT else "operator"
    with ctx.write():
        aid = _insert_attempt(ctx, eng.id, ob["id"], a, status="proposed", source=source)
        ctx.audit(
            action="attempt.propose",
            subject_type="attempt",
            subject_id=aid,
            engagement_id=eng.id,
            detail={"obligation_id": ob["id"], "outcome": a.outcome.value, "source": source},
        )
    return {
        "attempt_id": aid,
        "status": "proposed",
        "obligation_id": ob["id"],
        "warnings": warnings_of(ctx, aid),
        "note": "Proposal recorded. It does not change the obligation until a human accepts it.",
    }


def accept_attempt_proposal(
    ctx: ServiceContext, engagement_id: str, attempt_id: str, expected_row_version: int
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="attempt.accept",
        subject_type="attempt",
        subject_id=attempt_id,
        engagement_id=eng.id,
    )
    row = ctx.conn.execute(
        "SELECT * FROM attempt WHERE id = ? AND engagement_id = ?", (attempt_id, eng.id)
    ).fetchone()
    if row is None or row["status"] != "proposed":
        raise NotFound("proposed attempt not found")
    if ctx.conn.execute("SELECT 1 FROM attempt WHERE accepted_from = ?", (attempt_id,)).fetchone():
        raise Conflict("this proposal was already accepted")
    ob = load_obligation(ctx, eng.id, row["obligation_id"])
    _check_attemptable(ob)
    a = AttemptInput(
        outcome=Outcome(row["outcome"]),
        summary=row["summary"],
        conditions=row["conditions"],
        limitations=row["limitations"],
        not_tried=row["not_tried"] or "",
        performed_at=row["performed_at"],
        evidence=[
            EvidenceUse(**dict(e))
            for e in ctx.conn.execute(
                "SELECT evidence_id, role, quote FROM attempt_evidence WHERE attempt_id = ?",
                (attempt_id,),
            )
        ],
        retest=bool(row["is_retest"]),
    )
    a = _as_retest_if_stale(ob, a)
    with ctx.write():
        aid = _insert_attempt(
            ctx,
            eng.id,
            ob["id"],
            a,
            status="recorded",
            source=row["source"],
            accepted_from=attempt_id,
        )
        _apply_attempt(ctx, ob, aid, a, expected_row_version)
        ctx.audit(
            action="attempt.accept",
            subject_type="attempt",
            subject_id=aid,
            engagement_id=eng.id,
            detail={"proposal": attempt_id, "obligation_id": ob["id"]},
        )
    return load_obligation(ctx, eng.id, ob["id"])


def review_obligation(
    ctx: ServiceContext,
    engagement_id: str,
    obligation_id: str,
    value: str,
    note: str,
    expected_row_version: int,
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="obligation.review",
        subject_type="assessment_obligation",
        subject_id=obligation_id,
        engagement_id=eng.id,
    )
    try:
        target = Review(value)
    except ValueError as exc:
        raise ValidationFailed(f"invalid review state {value!r}") from exc
    ob = load_obligation(ctx, eng.id, obligation_id)
    current = Review(ob["review"])
    if target not in REVIEW_TRANSITIONS[current]:
        raise InvalidTransition(f"review cannot move from '{current}' to '{target}'")
    if (
        ob["execution"] != Execution.COMPLETED.value
        and ob["applicability"] != Applicability.NOT_APPLICABLE.value
    ):
        raise InvalidTransition("only completed or not-applicable obligations can be reviewed")
    if target in (Review.DISPUTED, Review.REJECTED) and not note.strip():
        raise ValidationFailed(f"'{target}' requires a note explaining why")
    with ctx.write():
        _update(ctx, ob, expected_row_version, {"review": target.value}, ctx.scrub(note))
        ctx.audit(
            action="obligation.review",
            subject_type="assessment_obligation",
            subject_id=ob["id"],
            engagement_id=eng.id,
            detail={"from": current.value, "to": target.value},
        )
    return load_obligation(ctx, eng.id, ob["id"])


def review_preview(ctx: ServiceContext, engagement_id: str, ids: list[str]) -> list[dict[str, Any]]:
    """What accepting these results would mean, one by one, before anything changes.

    "ready": nothing speaks against it. "look": a reviewer should open this one first.
    "refused": it cannot be accepted now. Accepting still goes through review_obligation.
    """
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW,
        action="obligation.review_preview",
        subject_type="assessment_obligation",
        engagement_id=eng.id,
    )
    ids = list(dict.fromkeys(ids))
    if not 1 <= len(ids) <= MAX_REVIEW:
        raise ValidationFailed(f"choose 1 to {MAX_REVIEW} checks")
    out = []
    for oid in ids:
        ob = load_obligation(ctx, eng.id, oid)
        attempt = ctx.conn.execute(
            "SELECT summary FROM attempt WHERE id = ?", (ob["deciding_attempt_id"],)
        ).fetchone()
        decided_out = ob["applicability"] == Applicability.NOT_APPLICABLE.value
        if Review.ACCEPTED not in REVIEW_TRANSITIONS[Review(ob["review"])]:
            state, reasons = "refused", [f"The review is already {ob['review']}."]
        elif ob["execution"] != Execution.COMPLETED.value and not decided_out:
            state, reasons = "refused", ["There is no result to review yet."]
        else:
            reasons = []
            if not decided_out:
                if not ob["evidence_count"]:
                    reasons.append("No evidence is linked, so it would not count as reviewed.")
                if ob["outcome"] == Outcome.INCONCLUSIVE.value:
                    reasons.append("The result is inconclusive.")
                if ob["freshness"] in (Freshness.STALE.value, Freshness.NEEDS_RETEST.value):
                    reasons.append("Something changed since this result.")
                if attempt is not None:
                    reasons += [w["message"] for w in warnings_of(ctx, ob["deciding_attempt_id"])]
            if ob["review"] == Review.DISPUTED.value:
                reasons.append("A reviewer disputed it.")
            state = "look" if reasons else "ready"
        out.append(
            {
                **{k: ob[k] for k in ("id", "control_id", "subject_label", "subject_id")},
                **{k: ob[k] for k in ("applicability", "outcome", "review", "evidence_count")},
                "row_version": ob["row_version"],
                "summary": attempt["summary"] if attempt else ob["na_reason"],
                "state": state,
                "reasons": reasons,
            }
        )
    return out


# ------------------------------------------------------------------ findings


def _cvss_vector(value: str | None) -> str | None:
    return cvss.parse(value).vector if value else None


def _cwe_id(value: str | None) -> str | None:
    if not value:
        return None
    m = re.fullmatch(r"(?:CWE-)?([1-9][0-9]{0,5})", value.strip(), re.IGNORECASE)
    if m is None:
        raise ValueError("a weakness looks like CWE-639")
    return f"CWE-{m[1]}"


class _FindingFields(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    description: str = Field(default="", max_length=50_000)
    impact: str = Field(default="", max_length=20_000)
    remediation: str = Field(default="", max_length=20_000)
    severity: str | None = Field(
        default=None, pattern=r"^(informational|low|medium|high|critical)$"
    )
    severity_basis: str = Field(default="", max_length=2000)
    cvss_vector: Annotated[str | None, AfterValidator(_cvss_vector)] = None
    cwe_id: Annotated[str | None, AfterValidator(_cwe_id)] = None


class FindingUpdate(_FindingFields):
    """New values for a draft. Only the fields that are given change."""

    title: str = Field(default="", min_length=1, max_length=300)


class FindingInput(_FindingFields):
    title: str = Field(min_length=1, max_length=300)
    attempt_ids: list[str] = Field(default_factory=list, max_length=50)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=100)


def _severity(severity: str | None, basis: str, vector: str | None) -> str | None:
    """The CVSS rating unless a human chose another severity and said why."""
    if vector is None:
        return severity
    try:
        rated = cvss.parse(vector)
    except ValueError as exc:  # only a restored archive can hold such a vector
        raise ValidationFailed(str(exc)) from None
    if severity is not None and severity != rated.severity and not basis:
        raise ValidationFailed(
            f"the CVSS score {rated.score} is rated {rated.severity}; to record {severity},"
            " give the reason in severity_basis",
            cvss_severity=rated.severity,
        )
    return severity or rated.severity


def rating(vector: str | None) -> dict[str, Any] | None:
    """The scored vector for display. A restored archive may hold a vector that does not parse."""
    if not vector:
        return None
    try:
        return cvss.parse(vector).as_dict()
    except ValueError:
        return None


def create_finding(ctx: ServiceContext, engagement_id: str, f: FindingInput) -> dict[str, Any]:
    """Create a draft finding (humans: EDIT; AI clients: DRAFT). Never confirmed on creation."""
    eng = ctx.engagement(engagement_id)
    perm = Permission.EDIT if ctx.actor.kind is ActorKind.HUMAN else Permission.DRAFT
    ctx.require(perm, action="finding.create", subject_type="finding", engagement_id=eng.id)
    for att in f.attempt_ids:
        if (
            ctx.conn.execute(
                "SELECT 1 FROM attempt WHERE id = ? AND engagement_id = ?", (att, eng.id)
            ).fetchone()
            is None
        ):
            raise NotFound("attempt not found in this engagement", attempt_id=att[:64])
    support = _check_evidence(ctx, eng.id, f.evidence_ids)
    contra = _check_evidence(ctx, eng.id, f.contradicting_evidence_ids)
    severity = _severity(f.severity, f.severity_basis, f.cvss_vector)
    r = Redactor(load_or_create_key(ctx.paths.root))
    fid = new_id("fnd")
    stamp = now_text()
    source = "ai_suggestion" if ctx.actor.kind is ActorKind.AGENT else "operator"
    with ctx.write() as conn:
        conn.execute(
            "INSERT INTO finding(id, engagement_id, title, description, impact, remediation,"
            " severity, severity_basis, cvss_vector, cwe_id, source, created_at, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                fid,
                eng.id,
                r.scrub_unparsed(f.title),
                r.scrub_unparsed(f.description),
                r.scrub_unparsed(f.impact),
                r.scrub_unparsed(f.remediation),
                severity,
                r.scrub_unparsed(f.severity_basis),
                f.cvss_vector,
                f.cwe_id,
                source,
                stamp,
                ctx.actor.id,
            ),
        )
        links = (
            [("derived_from_attempt", a) for a in sorted(set(f.attempt_ids))]
            + [("supporting_evidence", e) for e in support]
            + [("contradicting_evidence", e) for e in contra]
        )
        conn.executemany(
            "INSERT INTO finding_link(engagement_id, finding_id, link_type, target_id, created_at,"
            " created_by) VALUES (?, ?, ?, ?, ?, ?)",
            [(eng.id, fid, lt, t, stamp, ctx.actor.id) for lt, t in links],
        )
        ctx.audit(
            action="finding.create",
            subject_type="finding",
            subject_id=fid,
            engagement_id=eng.id,
            detail={"source": source, "links": len(links)},
        )
    return get_finding(ctx, eng.id, fid)


def get_finding(ctx: ServiceContext, engagement_id: str, finding_id: str) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(Permission.VIEW, action="finding.get", subject_type="finding", engagement_id=eng.id)
    row = ctx.conn.execute(
        "SELECT * FROM finding WHERE id = ? AND engagement_id = ?", (finding_id, eng.id)
    ).fetchone()
    if row is None:
        raise NotFound("finding not found")
    out = dict(row)
    out["cvss"] = rating(row["cvss_vector"])
    out["links"] = [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT link_type, target_id FROM finding_link WHERE finding_id = ?"
            " ORDER BY link_type, target_id",
            (finding_id,),
        )
    ]
    return out


def list_findings(ctx: ServiceContext, engagement_id: str) -> list[dict[str, Any]]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="finding.list", subject_type="finding", engagement_id=eng.id
    )
    return [
        {**dict(r), "cvss": rating(r["cvss_vector"])}
        for r in ctx.conn.execute(
            "SELECT id, title, status, severity, cvss_vector, cwe_id, source, created_at,"
            " reviewed_at FROM finding"
            " WHERE engagement_id = ? ORDER BY created_at, id LIMIT 1000",
            (eng.id,),
        )
    ]


def update_finding(
    ctx: ServiceContext,
    engagement_id: str,
    finding_id: str,
    changes: FindingUpdate,
    expected_row_version: int,
) -> dict[str, Any]:
    """Change the text or rating of a draft. A reviewed finding stays as it was reviewed."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EDIT,
        action="finding.update",
        subject_type="finding",
        subject_id=finding_id,
        engagement_id=eng.id,
    )
    f = get_finding(ctx, eng.id, finding_id)
    if f["status"] != "draft":
        raise InvalidTransition(f"finding is already {f['status']}")
    new = changes.model_dump(exclude_unset=True)
    if not new:
        raise ValidationFailed("nothing to change")
    followed = f["cvss"] is not None and f["severity"] == f["cvss"]["severity"]
    if "cvss_vector" in new and "severity" not in new and followed:
        new["severity"] = None  # the severity came from the old vector, so it moves with it
    r = Redactor(load_or_create_key(ctx.paths.root))
    for key in ("title", "description", "impact", "remediation", "severity_basis"):
        if key in new:
            new[key] = r.scrub_unparsed(new[key])
    after = {**f, **new}
    new["severity"] = _severity(after["severity"], after["severity_basis"], after["cvss_vector"])
    changed = sorted(k for k, v in new.items() if v != f[k])
    if not changed:
        return f
    with ctx.write() as conn:
        cur = conn.execute(
            f"UPDATE finding SET {', '.join(f'{k} = ?' for k in changed)},"  # noqa: S608 - model fields
            " row_version = row_version + 1 WHERE id = ? AND row_version = ? AND status = 'draft'",
            (*(new[k] for k in changed), finding_id, expected_row_version),
        )
        if cur.rowcount != 1:
            raise Conflict("finding changed concurrently; reload and retry")
        ctx.audit(
            action="finding.update",
            subject_type="finding",
            subject_id=finding_id,
            engagement_id=eng.id,
            detail={"changed": changed},
        )
    return get_finding(ctx, eng.id, finding_id)


def review_finding(
    ctx: ServiceContext,
    engagement_id: str,
    finding_id: str,
    decision: str,
    note: str,
    expected_row_version: int,
) -> dict[str, Any]:
    """Confirm or reject a draft finding. Confirmation requires reviewed evidence."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="finding.review",
        subject_type="finding",
        subject_id=finding_id,
        engagement_id=eng.id,
    )
    f = get_finding(ctx, eng.id, finding_id)
    if decision not in ("confirmed", "rejected"):
        raise ValidationFailed("decision must be 'confirmed' or 'rejected'")
    if f["status"] != "draft":
        raise InvalidTransition(f"finding is already {f['status']}")
    if decision == "rejected" and not note.strip():
        raise ValidationFailed("rejecting a finding requires a note")
    if decision == "confirmed":
        problems = []
        support = [lk["target_id"] for lk in f["links"] if lk["link_type"] == "supporting_evidence"]
        attempts = [
            lk["target_id"] for lk in f["links"] if lk["link_type"] == "derived_from_attempt"
        ]
        if not support:
            problems.append("no supporting evidence linked")
        reviewed = 0
        for att in attempts:
            r = ctx.conn.execute(
                "SELECT a.outcome, a.status, o.review, o.deciding_attempt_id FROM attempt a"
                " JOIN assessment_obligation o ON o.id = a.obligation_id WHERE a.id = ?",
                (att,),
            ).fetchone()
            if (
                r
                and r["status"] == "recorded"
                and r["outcome"] == "issue_observed"
                and r["review"] == "accepted"
                and r["deciding_attempt_id"] == att
            ):
                reviewed += 1
        if reviewed == 0:
            problems.append(
                "no linked attempt with outcome issue_observed whose obligation review is accepted"
            )
        if problems:
            raise ValidationFailed(
                "finding cannot be confirmed: " + "; ".join(problems), problems=problems
            )
    with ctx.write() as conn:
        cur = conn.execute(
            "UPDATE finding SET status = ?, reviewed_at = ?, reviewed_by = ?, review_note = ?,"
            " row_version = row_version + 1 WHERE id = ? AND row_version = ? AND status = 'draft'",
            (
                decision,
                now_text(),
                ctx.actor.id,
                ctx.scrub(note.strip())[:5000],
                finding_id,
                expected_row_version,
            ),
        )
        if cur.rowcount != 1:
            raise Conflict("finding changed concurrently; reload and retry")
        ctx.audit(
            action="finding.review",
            subject_type="finding",
            subject_id=finding_id,
            engagement_id=eng.id,
            detail={"decision": decision},
        )
    return get_finding(ctx, eng.id, finding_id)


# ------------------------------------------------------------------ coverage

COVERAGE_DEFINITIONS = {
    "denominator": "identified obligations with applicability = applicable (cancelled included)",
    "execution_completion": "applicable obligations with execution = completed / denominator",
    "evidence_reviewed_coverage": (
        "applicable obligations that are completed, current (freshness current or retested), "
        "review accepted, conclusive (no_issue_observed or issue_observed) and whose deciding "
        "attempt has at least one linked evidence artifact / denominator"
    ),
    "no_issue_observed": "no issue was observed under the recorded conditions; not proof of "
    "security",
    "discovery_completeness": "unknown: obligation coverage is not attack-surface coverage",
}


def _ratio(num: int, den: int) -> dict[str, Any]:
    if den == 0:
        return {"numerator": num, "denominator": 0, "value": None, "display": "not available"}
    return {
        "numerator": num,
        "denominator": den,
        "value": num / den,
        "display": f"{100 * num / den:.1f}%",
    }


def coverage(
    ctx: ServiceContext, engagement_id: str, *, pack: str | None = None, context: str | None = None
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="coverage.get", subject_type="coverage", engagement_id=eng.id
    )
    clauses, params = ["o.engagement_id = ?"], [eng.id]
    if pack:
        clause, value = pack_clause(ctx, pack)
        clauses.append(clause)
        params.append(value)
    if context:
        clauses.append("c.label = ?")
        params.append(context)
    rows = ctx.conn.execute(  # fixed clause strings only; values are bound parameters
        "SELECT o.applicability, o.execution, o.outcome, o.review, o.freshness,"  # noqa: S608
        " (SELECT count(*) FROM attempt_evidence ae WHERE ae.attempt_id = o.deciding_attempt_id)"
        " AS ev FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
        " JOIN assessment_context c ON c.id = o.context_id WHERE " + " AND ".join(clauses),
        params,
    ).fetchall()
    applicable = [r for r in rows if r["applicability"] == "applicable"]
    completed = [r for r in applicable if r["execution"] == "completed"]
    reviewed = [
        r
        for r in completed
        if r["freshness"] in {f.value for f in CURRENT_FRESHNESS}
        and r["review"] == "accepted"
        and r["outcome"] in {o.value for o in CONCLUSIVE}
        and r["ev"] > 0
    ]

    def count(pred: Any) -> int:
        return sum(1 for r in rows if pred(r))

    scope = repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.APPROVED)
    packs = [
        f"{r[0]}@{r[1]}"
        for r in ctx.conn.execute(
            "SELECT DISTINCT p.pack_id, p.version FROM assessment_obligation o"
            " JOIN control_template t ON t.id = o.template_id"
            " JOIN control_pack p ON p.id = t.pack_row_id"
            " WHERE o.engagement_id = ? ORDER BY 1, 2",
            (eng.id,),
        )
    ]
    return {
        "engagement_id": eng.id,
        "snapshot_at": now_text(),
        "scope_version_no": scope.version_no if scope else None,
        "packs": packs,
        "filters": {"pack": pack, "context": context},
        "identified_obligations": len(rows),
        "applicable": len(applicable),
        "execution_completion": _ratio(len(completed), len(applicable)),
        "evidence_reviewed_coverage": _ratio(len(reviewed), len(applicable)),
        "counts": {
            "unknown_applicability": count(lambda r: r["applicability"] == "unknown"),
            "not_applicable": count(lambda r: r["applicability"] == "not_applicable"),
            "blocked": sum(1 for r in applicable if r["execution"] == "blocked"),
            "cancelled": sum(1 for r in applicable if r["execution"] == "cancelled"),
            "incomplete": sum(1 for r in applicable if r["execution"] != "completed"),
            "completed_unreviewed": sum(1 for r in completed if r["review"] != "accepted"),
            "completed_without_evidence": sum(1 for r in completed if r["ev"] == 0),
            "stale": sum(1 for r in applicable if r["freshness"] in ("stale", "needs_retest")),
            "inconclusive": sum(1 for r in completed if r["outcome"] == "inconclusive"),
            "issue_observed": sum(1 for r in completed if r["outcome"] == "issue_observed"),
            "no_issue_observed": sum(1 for r in completed if r["outcome"] == "no_issue_observed"),
        },
        "excluded_from_reviewed_coverage": [
            "stale",
            "needs_retest",
            "unreviewed",
            "disputed",
            "rejected",
            "inconclusive",
            "no evidence",
        ],
        "definitions": COVERAGE_DEFINITIONS,
        "discovery_completeness": "unknown",
    }
