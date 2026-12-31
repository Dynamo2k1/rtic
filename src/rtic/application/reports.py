"""Engagement reports: Markdown, CSV and JSON (spec §13).

Every report states scope, evidence sources, exclusions, unknowns, the coverage denominator, outcome
definitions, the date and the limitations, and keeps *no issue observed*, *not assessed* and
*inconclusive* apart. Writing a report file is an export: humans only, audited, owner-only file
mode, atomic write, and no silent overwrite.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from rtic import __version__
from rtic.application import obligations as obl
from rtic.application import scanner_results
from rtic.application.context import ServiceContext
from rtic.domain.clock import now_text
from rtic.domain.enums import Permission, RuleEffect, ScopeStatus
from rtic.errors import Conflict, ValidationFailed
from rtic.reporting.render import render_markdown, to_csv
from rtic.storage import repositories as repo
from rtic.storage.db import read_snapshot

FORMATS = ("markdown", "json", "csv-obligations", "csv-findings")
MAX_ATTENTION = 200

STATEMENT = (
    "This is a record of operator-recorded assessment work, not a certification. RTIC performs no "
    "testing itself. 'No issue observed' means no issue was observed under the recorded "
    "conditions; it does not mean the subject is secure. Coverage is obligation coverage, "
    "not attack-surface coverage."
)
LIMITATIONS = (
    "Coverage counts only obligations generated from the listed control packs for the observed "
    "operations. Untested or unobserved functionality is not represented.",
    "Discovery completeness is unknown: imports are partial captures chosen by the operator.",
    "Stale and needs-retest conclusions are excluded from evidence-reviewed coverage.",
    "Evidence is redacted before storage. Redaction is pattern and name based and can miss secrets "
    "or remove harmless values.",
    "Change detection compares observed metadata (parameter names, authentication patterns, "
    "response media types). It cannot see behaviour changes behind an unchanged request shape.",
    "Control packs marked experimental have not been reviewed against their referenced standards.",
    "Imported text (paths, names, reasons) is untrusted data reproduced as observed.",
)
OUTCOME_DEFINITIONS = {
    "issue_observed": "an attempt observed an issue under its recorded conditions",
    "no_issue_observed": "an attempt observed no issue under its recorded conditions (not proof of "
    "security)",
    "inconclusive": "an attempt was made but did not reach a conclusion",
    "not_assessed": "applicable, but no completed attempt (planned, in progress, blocked, "
    "cancelled or not started)",
    "unknown_applicability": "not yet decided whether the control applies",
    "not_applicable": "decided not to apply, with a recorded reason",
    "stale": "a completed conclusion whose subject or scope changed since; needs triage or retest",
}

_MATRIX_SQL = (
    "SELECT o.id, t.control_id, t.title AS control_title, p.pack_id || '@' || p.version AS pack,"
    " c.label AS context, o.subject_type, op.method, op.path, op.graphql_operation_name,"
    " coalesce(i.identity_key, ea.identity_key) AS origin,"
    " CASE WHEN i.kind = 'network_service' THEN trim(coalesce(i.service_name, 'unknown') || ' '"
    " || coalesce(i.product, '') || ' ' || coalesce(i.version, '')) END AS service,"
    " CASE WHEN en.id IS NOT NULL THEN en.object_type || ' ' || en.name END AS entity,"
    " o.applicability, o.applicability_source, o.execution, o.outcome, o.review, o.freshness,"
    " o.priority, o.owner, o.due_date, o.blocker, o.na_reason, o.deciding_attempt_id,"
    " (SELECT count(*) FROM attempt a WHERE a.obligation_id = o.id AND a.status = 'recorded')"
    " AS attempts,"
    " (SELECT count(*) FROM attempt_evidence ae WHERE ae.attempt_id = o.deciding_attempt_id)"
    " AS evidence_count, o.updated_at"
    " FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
    " JOIN control_pack p ON p.id = t.pack_row_id JOIN assessment_context c ON c.id = o.context_id"
    " LEFT JOIN operation op ON op.id = o.subject_id"
    " LEFT JOIN interface i ON i.id = coalesce(op.interface_id, o.subject_id)"
    " LEFT JOIN entity en ON en.id = o.subject_id"
    " LEFT JOIN asset ea ON ea.id = en.asset_id"
    " WHERE o.engagement_id = ?"
    " ORDER BY t.control_id, origin, op.path, op.method, en.name, c.label, o.id"
)
MATRIX_COLUMNS = (
    "id",
    "control_id",
    "control_title",
    "pack",
    "context",
    "subject_type",
    "origin",
    "method",
    "path",
    "graphql_operation_name",
    "service",
    "entity",
    "applicability",
    "applicability_source",
    "execution",
    "outcome",
    "review",
    "freshness",
    "priority",
    "owner",
    "due_date",
    "blocker",
    "na_reason",
    "attempts",
    "evidence_count",
    "deciding_attempt_id",
    "updated_at",
)
FINDING_COLUMNS = (
    "id",
    "status",
    "title",
    "severity",
    "severity_basis",
    "cvss_version",
    "cvss_score",
    "cvss_vector",
    "cwe_id",
    "source",
    "description",
    "impact",
    "remediation",
    "supporting_evidence",
    "contradicting_evidence",
    "derived_from_attempts",
    "created_at",
    "reviewed_at",
    "reviewed_by",
)


def _actor_label(ctx: ServiceContext, actor_id: str | None) -> str:
    if not actor_id:
        return ""
    row = ctx.conn.execute("SELECT kind, name FROM actor WHERE id = ?", (actor_id,)).fetchone()
    return f"{row['kind']}:{row['name']}" if row else actor_id


def _matrix(ctx: ServiceContext, eid: str) -> list[dict[str, Any]]:
    return [dict(r) for r in ctx.conn.execute(_MATRIX_SQL, (eid,))]


def _findings(ctx: ServiceContext, eid: str) -> list[dict[str, Any]]:
    out = []
    for r in ctx.conn.execute(
        "SELECT * FROM finding WHERE engagement_id = ? ORDER BY created_at, id", (eid,)
    ):
        f = dict(r)
        links: dict[str, list[str]] = {
            "supporting_evidence": [],
            "contradicting_evidence": [],
            "derived_from_attempt": [],
            "scanner_result": [],
        }
        for link in ctx.conn.execute(
            "SELECT link_type, target_id FROM finding_link WHERE finding_id = ?"
            " ORDER BY link_type, target_id",
            (r["id"],),
        ):
            links[link["link_type"]].append(link["target_id"])
        f["evidence"] = links["supporting_evidence"]
        f["contradicting"] = links["contradicting_evidence"]
        f["attempts"] = links["derived_from_attempt"]
        f["scanner_results"] = links["scanner_result"]
        f["reviewed_by"] = _actor_label(ctx, f["reviewed_by"])
        f["cvss"] = obl.rating(f["cvss_vector"])
        out.append(f)
    return out


def _attention(rows: list[dict[str, Any]], pred: Any, note: Any) -> dict[str, Any]:
    items = [{**r, "note": note(r)} for r in rows if pred(r)]
    return {
        "total": len(items),
        "items": items[:MAX_ATTENTION],
        "truncated": len(items) > MAX_ATTENTION,
    }


def report_data(ctx: ServiceContext, engagement_id: str) -> dict[str, Any]:
    """Everything a report states, from one consistent snapshot."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="report.data", subject_type="engagement", engagement_id=eng.id
    )
    conn = ctx.conn
    with read_snapshot(conn):
        scope = repo.get_scope_by_status(conn, eng.id, ScopeStatus.APPROVED)
        history = [
            {"version_no": v.version_no, "status": v.status.value, "approved_at": v.approved_at}
            for v in repo.list_scope_versions(conn, eng.id)
        ]
        batches = []
        for b in conn.execute(
            "SELECT id, adapter, adapter_version, source_name, source_sha256, created_at, summary"
            " FROM import_batch WHERE engagement_id = ? ORDER BY created_at, id",
            (eng.id,),
        ):
            summ = json.loads(b["summary"])
            batches.append(
                {
                    **{
                        k: b[k]
                        for k in (
                            "id",
                            "adapter",
                            "adapter_version",
                            "source_name",
                            "source_sha256",
                            "created_at",
                        )
                    },
                    **{
                        k: summ.get(k, 0)
                        for k in ("entries", "accepted", "quarantined", "rejected")
                    },
                }
            )
        cov = obl.coverage(ctx, eng.id)
        rows = _matrix(ctx, eng.id)
        findings = _findings(ctx, eng.id)
        scanner = scanner_results.summary(ctx, eng.id)
        quarantined = conn.execute(
            "SELECT count(*) FROM source_record WHERE engagement_id = ? AND status = 'quarantined'",
            (eng.id,),
        ).fetchone()[0]
        needs_review = conn.execute(
            "SELECT count(*) FROM operation WHERE engagement_id = ?"
            " AND scope_decision = 'needs_review'",
            (eng.id,),
        ).fetchone()[0]
        change_reasons = {
            r["obligation_id"]: r["reason"]
            for r in conn.execute(
                "SELECT obligation_id, reason FROM change_record WHERE engagement_id = ?"
                " AND status IN ('open', 'confirmed') ORDER BY detected_at, id",
                (eng.id,),
            )
        }
    applicable = [r for r in rows if r["applicability"] == "applicable"]
    completed = [r for r in applicable if r["execution"] == "completed"]
    breakdown = {
        "issue_observed": sum(1 for r in completed if r["outcome"] == "issue_observed"),
        "no_issue_observed": sum(1 for r in completed if r["outcome"] == "no_issue_observed"),
        "inconclusive": sum(1 for r in completed if r["outcome"] == "inconclusive"),
        "not_assessed": len(applicable) - len(completed),
        "unknown_applicability": sum(1 for r in rows if r["applicability"] == "unknown"),
        "not_applicable": sum(1 for r in rows if r["applicability"] == "not_applicable"),
        "stale": sum(1 for r in applicable if r["freshness"] in ("stale", "needs_retest")),
    }
    scope_out = None
    if scope:
        scope_out = {
            "id": scope.id,
            "version_no": scope.version_no,
            "approved_at": scope.approved_at,
            "approved_by": _actor_label(ctx, scope.approved_by),
            "source_ref": scope.source_ref,
            "expires_at": scope.expires_at,
            "rules": [
                {
                    "effect": r.effect.value,
                    "kind": r.kind.value,
                    "value": r.value_norm,
                    "ports": ",".join(str(p) for p in r.ports) if r.ports else None,
                }
                for r in scope.rules
            ],
            "permitted_activities": list(scope.permitted_activities),
            "prohibited_activities": list(scope.prohibited_activities),
            "constraints": scope.constraints_text,
        }
    return {
        "report_format": "rtic-report/1",
        "generated_at": now_text(),
        "generated_by": ctx.actor.label,
        "rtic_version": __version__,
        "statement": STATEMENT,
        "engagement": {
            "id": eng.id,
            "name": eng.name,
            "objective": eng.objective,
            "owner": eng.owner,
            "authorization_ref": eng.authorization_ref,
            "status": eng.status.value,
            "starts_on": eng.starts_on,
            "ends_on": eng.ends_on,
        },
        "scope": scope_out,
        "scope_history": history,
        "sources": batches,
        "exclusions": {
            "scope_excludes": [
                r.value_norm
                for r in (scope.rules if scope else ())
                if r.effect is RuleEffect.EXCLUDE
            ],
            "quarantined_entries": quarantined,
            "operations_needing_scope_review": needs_review,
        },
        "coverage": cov,
        "outcome_breakdown": breakdown,
        "findings": {
            "confirmed": [f for f in findings if f["status"] == "confirmed"],
            "unconfirmed": [
                {"id": f["id"], "title": f["title"], "source": f["source"]}
                for f in findings
                if f["status"] == "draft"
            ],
            "rejected": sum(1 for f in findings if f["status"] == "rejected"),
        },
        "scanner_results": scanner,
        "attention": {
            "issue_observed": _attention(
                completed, lambda r: r["outcome"] == "issue_observed", lambda r: ""
            ),
            "inconclusive": _attention(
                completed, lambda r: r["outcome"] == "inconclusive", lambda r: ""
            ),
            "blocked": _attention(
                applicable, lambda r: r["execution"] == "blocked", lambda r: r["blocker"]
            ),
            "stale": _attention(
                rows,
                lambda r: r["freshness"] in ("stale", "needs_retest"),
                lambda r: change_reasons.get(r["id"], r["freshness"]),
            ),
        },
        "definitions": {**cov["definitions"], **OUTCOME_DEFINITIONS},
        "limitations": list(LIMITATIONS),
        "_matrix": rows,
        "_findings": findings,
    }


def render_report(data: dict[str, Any], fmt: str) -> str:
    if fmt == "markdown":
        return render_markdown(data)
    if fmt == "json":
        public = {k: v for k, v in data.items() if not k.startswith("_")}
        public["obligations"] = data["_matrix"]
        return json.dumps(public, indent=1, sort_keys=True, ensure_ascii=False, default=str) + "\n"
    if fmt == "csv-obligations":
        return render_csv_obligations(data)
    if fmt == "csv-findings":
        return render_csv_findings(data)
    raise ValidationFailed(f"unknown report format {fmt!r}", supported=list(FORMATS))


def render_csv_obligations(data: dict[str, Any]) -> str:
    return to_csv(MATRIX_COLUMNS, ([r[c] for c in MATRIX_COLUMNS] for r in data["_matrix"]))


def render_csv_findings(data: dict[str, Any]) -> str:
    return to_csv(
        FINDING_COLUMNS,
        (
            [
                f["id"],
                f["status"],
                f["title"],
                f["severity"],
                f["severity_basis"],
                f["cvss"]["version"] if f["cvss"] else None,
                f["cvss"]["score"] if f["cvss"] else None,
                f["cvss_vector"],
                f["cwe_id"],
                f["source"],
                f["description"],
                f["impact"],
                f["remediation"],
                " ".join(f["evidence"]),
                " ".join(f["contradicting"]),
                " ".join(f["attempts"]),
                f["created_at"],
                f["reviewed_at"],
                f["reviewed_by"],
            ]
            for f in data["_findings"]
        ),
    )


def write_report(
    ctx: ServiceContext,
    engagement_id: str,
    path: Path,
    fmt: str,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EXPORT,
        action="report.write",
        subject_type="engagement",
        subject_id=eng.id,
        engagement_id=eng.id,
    )
    if fmt not in FORMATS:
        raise ValidationFailed(f"unknown report format {fmt!r}", supported=list(FORMATS))
    if path.exists() and not overwrite:
        raise Conflict("output file exists; pass overwrite to replace it", path=path.name)
    text = render_report(report_data(ctx, eng.id), fmt)
    data = text.encode("utf-8")
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    with ctx.write():
        ctx.audit(
            action="report.write",
            subject_type="engagement",
            subject_id=eng.id,
            engagement_id=eng.id,
            detail={"file": path.name, "format": fmt, "bytes": len(data)},
        )
    return {"path": str(path), "format": fmt, "bytes": len(data)}


_MEDIA = {
    "markdown": ("text/markdown; charset=utf-8", "md"),
    "json": ("application/json", "json"),
    "csv-obligations": ("text/csv; charset=utf-8", "obligations.csv"),
    "csv-findings": ("text/csv; charset=utf-8", "findings.csv"),
}


def render_download(ctx: ServiceContext, engagement_id: str, fmt: str) -> tuple[bytes, str, str]:
    """Report bytes for a browser download: the same EXPORT check and audit as write_report."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.EXPORT,
        action="report.download",
        subject_type="engagement",
        subject_id=eng.id,
        engagement_id=eng.id,
    )
    if fmt not in FORMATS:
        raise ValidationFailed(f"unknown report format {fmt!r}", supported=list(FORMATS))
    data = render_report(report_data(ctx, eng.id), fmt).encode("utf-8")
    with ctx.write():
        ctx.audit(
            action="report.download",
            subject_type="engagement",
            subject_id=eng.id,
            engagement_id=eng.id,
            detail={"format": fmt, "bytes": len(data)},
        )
    media, ext = _MEDIA[fmt]
    return data, media, ext
