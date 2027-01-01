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
from rtic.application import coverage_map, retests, scanner_results
from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.domain.clock import now_text
from rtic.domain.enums import Permission, RuleEffect, ScopeStatus
from rtic.errors import Conflict, ValidationFailed
from rtic.evidence.redaction import Redactor, load_or_create_key
from rtic.reporting.html_report import render_html
from rtic.reporting.render import render_markdown, to_csv
from rtic.storage import repositories as repo
from rtic.storage.db import read_snapshot

FORMATS = ("html", "markdown", "json", "csv-obligations", "csv-findings")
MAX_ATTENTION = 200
MAX_RESIDUAL = 200  # rows listed per state; totals are always complete
MAX_RETESTS = 200
MAX_CHECK_IDS = 20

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
    "SELECT o.id, " + obl.STATE_SQL + " AS state,"  # noqa: S608 - constant fragments only
    " t.control_id, t.title AS control_title, p.pack_id || '@' || p.version AS pack,"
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
    "retest_state",
    "risk_accepted_by",
    "risk_accepted_until",
)


def _actor_label(ctx: ServiceContext, actor_id: str | None) -> str:
    if not actor_id:
        return ""
    row = ctx.conn.execute("SELECT kind, name FROM actor WHERE id = ?", (actor_id,)).fetchone()
    return f"{row['kind']}:{row['name']}" if row else actor_id


def _matrix(ctx: ServiceContext, eid: str) -> list[dict[str, Any]]:
    return [dict(r) for r in ctx.conn.execute(_MATRIX_SQL, (eid,))]


def _proof(ctx: ServiceContext, attempts: list[str]) -> list[dict[str, Any]]:
    """Named evidence of recorded attempts. A proposal is nobody's decision and stays out."""
    out = []
    for a in attempts:
        row = ctx.conn.execute(
            "SELECT o.review = 'accepted' AND o.deciding_attempt_id = a.id AS accepted"
            " FROM attempt a JOIN assessment_obligation o ON o.id = a.obligation_id"
            " WHERE a.id = ? AND a.status = 'recorded'",
            (a,),
        ).fetchone()
        if row:
            out += [
                {"attempt_id": a, "accepted": bool(row["accepted"]), **u}
                for u in obl.evidence_use(ctx, a)
                if u["role"] in ("proof", "baseline") or u["quote"]
            ]
    return out


def _findings(ctx: ServiceContext, eid: str) -> list[dict[str, Any]]:
    out = []
    since = retests.after_report(ctx, eid)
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
        f["proof"] = _proof(ctx, f["attempts"])
        f["reviewed_by"] = _actor_label(ctx, f["reviewed_by"])
        f["cvss"] = obl.rating(f["cvss_vector"])
        later = since.get(f["id"])
        f["risk"] = later["risk"] if later else None
        f["retest"] = {k: later[k] for k in ("state", "label", "places")} if later else None
        out.append(f)
    return out


_RETEST_SQL = (
    "SELECT a.id, a.obligation_id, a.outcome, a.performed_at, a.summary, b.id AS b_id,"
    " b.outcome AS b_outcome, b.performed_at AS b_performed_at, b.summary AS b_summary"
    " FROM attempt a LEFT JOIN attempt b ON b.id = (SELECT p.id FROM attempt p"
    " WHERE p.obligation_id = a.obligation_id AND p.status = 'recorded' AND p.rowid < a.rowid"
    " ORDER BY p.rowid DESC LIMIT 1)"
    " WHERE a.engagement_id = ? AND a.status = 'recorded' AND a.is_retest = 1"
    " ORDER BY a.rowid DESC LIMIT ?"
)


def _retests(ctx: ServiceContext, eid: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Newest first, each beside the attempt it repeats. Attempts are immutable, so both stand."""
    by_id = {r["id"]: r for r in rows}
    return [
        {
            "obligation": by_id[r["obligation_id"]],
            "before": {k: r[f"b_{k}"] for k in ("id", "outcome", "performed_at", "summary")}
            if r["b_id"]
            else None,
            "after": {k: r[k] for k in ("id", "outcome", "performed_at", "summary")},
        }
        for r in ctx.conn.execute(_RETEST_SQL, (eid, MAX_RETESTS))
    ]


def _not_tried(ctx: ServiceContext, eid: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Accepted results that say what their test left out."""
    gaps = {
        r["id"]: r["not_tried"]
        for r in ctx.conn.execute(
            "SELECT id, not_tried FROM attempt WHERE engagement_id = ? AND not_tried != ''",
            (eid,),
        )
    }
    items = [
        {**r, "note": gaps[r["deciding_attempt_id"]]}
        for r in rows
        if r["state"] == "reviewed" and r["deciding_attempt_id"] in gaps
    ]
    return {"total": len(items), "items": items[:MAX_RESIDUAL]}


def _residual(rows: list[dict[str, Any]], reasons: dict[str, str]) -> dict[str, Any]:
    """Everything that is not a reviewed, current result, by state, with the recorded reason."""
    out = {}
    for state in ("blocked", "open", "stale", "concluded", "unknown"):
        items = [r for r in rows if r["state"] == state]
        out[state] = {
            "total": len(items),
            "items": [
                {
                    **r,
                    "note": r["blocker"]
                    if state == "blocked"
                    else reasons.get(r["id"], r["freshness"])
                    if state == "stale"
                    else f"{r['outcome']}, {r['review']}"
                    if state == "concluded"
                    else "",
                }
                for r in items[:MAX_RESIDUAL]
            ],
        }
    return out


def _not_applicable(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], int] = {}
    for r in rows:
        if r["state"] == "not_applicable":
            key = (r["control_id"], r["control_title"], r["na_reason"] or "")
            groups[key] = groups.get(key, 0) + 1
    return [
        {"control_id": c, "control_title": t, "reason": why, "count": n}
        for (c, t, why), n in groups.items()
    ]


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
        cov_map = coverage_map.coverage_map(ctx, eng.id)
        trend = coverage_map.coverage_trend(ctx, eng.id)
        rows = _matrix(ctx, eng.id)
        findings = _findings(ctx, eng.id)
        repeated = _retests(ctx, eng.id, rows)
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
        "coverage_map": cov_map,
        "coverage_trend": trend,
        "residual": _residual(rows, change_reasons),
        "not_applicable": _not_applicable(rows),
        "not_tried": _not_tried(ctx, eng.id, rows),
        "retests": repeated,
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


# ------------------------------------------------------------------ before sending

# Every exported column with text that people or agents typed, and the record to name for it.
# A test compares this with the archive, so a new column cannot be forgotten.
_TYPED_TEXT: dict[str, tuple[str, tuple[str, ...]]] = {
    "program": ("id", ("name", "description")),
    "engagement": ("id", ("name", "objective", "owner", "authorization_ref")),
    "scope_version": (
        "id",
        (
            "source_ref",
            "notes",
            "constraints_text",
            "retention_text",
            "permitted_activities",
            "prohibited_activities",
        ),
    ),
    "scope_rule": ("id", ("note",)),
    "assessment_context": ("id", ("label", "environment", "description")),
    "finding": (
        "id",
        (
            "title",
            "description",
            "impact",
            "remediation",
            "severity_basis",
            "owner",
            "review_note",
        ),
    ),
    "attempt": ("id", ("summary", "conditions", "limitations", "not_tried")),
    "attempt_evidence": ("attempt_id", ("quote",)),
    "assessment_obligation": (
        "id",
        ("applicability_rationale", "na_reason", "blocker", "owner"),
    ),
    "obligation_event": ("obligation_id", ("reason",)),
    "change_record": ("id", ("reason", "decision_note")),
    "proposal": ("id", ("text", "payload", "decision_note")),
    "review_task": ("id", ("title", "note")),
    "scanner_result": ("id", ("reason",)),
    "risk_acceptance": ("finding_id", ("owner", "reason", "end_note")),
}


def _possible_secrets(ctx: ServiceContext, eid: str) -> list[str]:
    """Records whose text today's redaction would still change: older versions let more through."""
    r = Redactor(load_or_create_key(ctx.paths.root))
    hits: dict[str, None] = {}  # in order, each record once
    clean: set[str] = {""}  # most reasons repeat, for example the ones a control pack gives
    for table, (record, fields) in _TYPED_TEXT.items():
        where = {
            "program": "id = (SELECT program_id FROM engagement WHERE id = ?)",
            "engagement": "id = ?",
            # The first event of a check is RTIC's own planning text, with control IDs such as
            # "WEBAPI-SESSION:" that look like the name of a secret.
            "obligation_event": "engagement_id = ? AND from_value IS NOT NULL",
        }.get(table, "engagement_id = ?")
        for row in ctx.conn.execute(
            f"SELECT {record}, {', '.join(fields)} FROM {table} WHERE {where}",  # noqa: S608
            (eid,),
        ):
            texts = {row[f] or "" for f in fields} - clean
            dirty = {t for t in texts if r.scrub_unparsed(t) != t}
            clean |= texts - dirty
            if dirty:
                hits[row[record]] = None
    return list(hits)


def report_checks(ctx: ServiceContext, engagement_id: str) -> dict[str, Any]:
    """What to settle before a report leaves the building.

    ``fix`` items make a report wrong, incomplete or unsafe. ``open`` items are fine to send: the
    report states them, and the list only makes sure that nobody is surprised. ``passed`` and
    ``skipped`` name every other check, so that silence never looks like a good result."""
    data = report_data(ctx, engagement_id)
    eid = data["engagement"]["id"]
    items: list[dict[str, Any]] = []
    passed: list[str] = []
    skipped: list[dict[str, str]] = []

    def add(
        code: str,
        level: str,
        message: str,
        ids: list[str],
        count: int | None = None,
        *,
        nothing: str | None = None,
    ) -> None:
        """``nothing`` says why there was nothing to look at."""
        n = len(ids) if count is None else count
        if nothing:
            skipped.append({"code": code, "reason": nothing})
        elif not n:
            passed.append(code)
        else:
            items.append(
                {
                    "code": code,
                    "level": level,
                    "message": message,
                    "count": n,
                    "ids": ids[:MAX_CHECK_IDS],
                }
            )

    scope = data["scope"]
    confirmed = data["findings"]["confirmed"]
    no_findings = None if confirmed else "There are no confirmed findings."
    quotes = [u for f in confirmed for u in f["proof"] if u["quote"]]
    no_plan = None if data["_matrix"] else "No checks are planned."
    add("scope_missing", "fix", "No approved scope: the work has no authorization.", [], not scope)
    add(
        "possible_secret",
        "fix",
        "Text that looks like it holds a password, token or cookie. Remove it and rotate the "
        "secret.",
        _possible_secrets(ctx, eid),
    )
    add(
        "quote_not_found",
        "fix",
        "Confirmed findings with a quote that is not in the evidence it names.",
        [f["id"] for f in confirmed if any(u["quote_check"] == "not_found" for u in f["proof"])],
        nothing=no_findings or (None if quotes else "No quote is recorded for a finding."),
    )
    add(
        "quote_not_checked",
        "open",
        "Confirmed findings with a quote that could not be compared with its evidence.",
        [f["id"] for f in confirmed if any(u["quote_check"] == "not_checked" for u in f["proof"])],
        nothing=no_findings or (None if quotes else "No quote is recorded for a finding."),
    )
    add(
        "finding_incomplete",
        "fix",
        "Confirmed findings without a severity, description, impact or remediation.",
        [
            f["id"]
            for f in confirmed
            if not all(f[k] for k in ("severity", "description", "impact", "remediation"))
        ],
        nothing=no_findings,
    )
    linked = {
        r[0]
        for r in ctx.conn.execute(
            "SELECT a.obligation_id FROM finding_link l JOIN attempt a ON a.id = l.target_id"
            " JOIN finding f ON f.id = l.finding_id WHERE l.engagement_id = ?"
            " AND l.link_type = 'derived_from_attempt' AND f.status != 'rejected'",
            (eid,),
        )
    }
    add(
        "issue_without_finding",
        "fix",
        "An issue was observed, but no finding describes it.",
        [
            r["id"]
            for r in data["_matrix"]
            if r["applicability"] == "applicable"
            and r["outcome"] == "issue_observed"
            and r["id"] not in linked
        ],
        nothing=no_plan,
    )
    accepted = [
        r for r in data["_matrix"] if r["review"] == "accepted" and r["deciding_attempt_id"]
    ]
    no_accepted = None if accepted else "No result is accepted."
    add(
        "accepted_without_evidence",
        "open",
        "Accepted results without evidence. They do not count as covered.",
        [r["id"] for r in accepted if not r["evidence_count"]],
        nothing=no_accepted,
    )
    add(
        "accepted_with_gaps",
        "open",
        "Accepted results that do not name their proof, their conditions or what was not tried.",
        [r["id"] for r in accepted if obl.warnings_of(ctx, r["deciding_attempt_id"])],
        nothing=no_accepted,
    )
    add(
        "proof_without_baseline",
        "open",
        "Confirmed findings with a proof but no baseline: nothing shows the normal result.",
        [
            f["id"]
            for f in confirmed
            if {u["role"] for u in f["proof"] if u["accepted"]} & {"proof", "baseline"} == {"proof"}
        ],
        nothing=no_findings,
    )
    drafts = data["findings"]["unconfirmed"]
    add(
        "draft_findings",
        "open",
        "Draft findings. The report only lists their titles.",
        [f["id"] for f in drafts],
    )
    add(
        "risk_ended",
        "open",
        "Findings whose risk was accepted until a day that has passed.",
        retests.ended_risks({f["id"]: {**f["retest"], "risk": f["risk"]} for f in confirmed}),
        nothing=no_findings,
    )
    waiting = [
        r[0]
        for r in ctx.conn.execute(
            "SELECT id FROM proposal WHERE engagement_id = ? AND status = 'open' UNION ALL"
            " SELECT a.id FROM attempt a WHERE a.engagement_id = ? AND a.status = 'proposed'"
            " AND NOT EXISTS (SELECT 1 FROM attempt b WHERE b.accepted_from = a.id)",
            (eid, eid),
        )
    ]
    add("open_proposals", "open", "Proposals that nobody accepted or rejected.", waiting)
    new = data["scanner_results"]["by_status"]["new"]
    ids = [r["id"] for r in scanner_results.list_results(ctx, eid, status="new", limit=20)["items"]]
    add("scanner_results_new", "open", "Scanner results that nobody reviewed.", ids, new)
    for code, state, message in (
        ("stale", "stale", "Results that a later change made stale."),
        ("not_accepted", "concluded", "Results that no reviewer accepted."),
        ("blocked", "blocked", "Blocked work."),
        ("not_done", "open", "Applicable work that was not done."),
        ("unknown_applicability", "unknown", "Controls nobody decided to apply or not."),
    ):
        left = data["residual"][state]
        add(code, "open", message, [o["id"] for o in left["items"]], left["total"], nothing=no_plan)
    expires = scope["expires_at"] if scope else None
    add(
        "scope_expired",
        "open",
        "The approved scope has expired.",
        [scope["id"]] if scope and expires and expires < data["generated_at"] else [],
        nothing=None
        if expires
        else "The scope has no end date."
        if scope
        else "There is no scope.",
    )
    items.sort(key=lambda x: x["level"] != "fix")
    return {
        "ready": not any(x["level"] == "fix" for x in items),
        "items": items,
        "passed": passed,
        "skipped": skipped,
    }


def render_report(data: dict[str, Any], fmt: str) -> str:
    if fmt == "html":
        return render_html(data)
    if fmt == "markdown":
        return render_markdown(data)
    if fmt == "json":
        public = {k: v for k, v in data.items() if not k.startswith("_")}
        public["obligations"] = data["_matrix"]
        del public["residual"]  # the obligations below carry the state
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
                f["retest"]["state"] if f["retest"] else None,
                f["risk"]["owner"] if f["risk"] else None,
                f["risk"]["until"] if f["risk"] else None,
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
    "html": ("text/html; charset=utf-8", "html"),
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
