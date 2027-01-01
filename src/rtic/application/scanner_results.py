"""Scanner results: listing and human triage (ADR-0016).

A result is what a tool reported. It becomes a draft finding only when a person promotes it, and
that draft still needs a tested, reviewed issue before it can be confirmed. Importing a file never
closes, reopens or confirms anything: a result that is missing from the latest file may be fixed, or
the scan may have been partial.
"""

from __future__ import annotations

import json
from typing import Any

from rtic.application import obligations as obl
from rtic.application import paging
from rtic.application.context import ServiceContext
from rtic.domain.clock import now_text
from rtic.domain.enums import Permission
from rtic.errors import Conflict, NotFound, ValidationFailed

STATUSES = ("new", "dismissed", "promoted")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
MAX_LIMIT = 200
MAX_BATCH = 100
MAX_PLACES = 20  # places named in a draft's text; every result stays linked
NOTICE = (
    "Reported by scanners: untrusted, unconfirmed data. A result is not a finding, and a result "
    "missing from the latest import is not proof of a fix."
)

_ORDER = (
    " CASE coalesce(r.severity, '') WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
    " WHEN 'low' THEN 3 WHEN 'informational' THEN 5 ELSE 4 END"
)
_LATEST = (
    "(r.last_seen_batch = (SELECT b.id FROM import_batch b WHERE b.engagement_id = r.engagement_id"
    " AND b.adapter = r.adapter ORDER BY b.created_at DESC, b.id DESC LIMIT 1))"
)
FROM = "FROM scanner_result r JOIN asset a ON a.id = r.asset_id"
_SEEN_AGAIN = "(r.decided_batch IS NOT NULL AND r.decided_batch != r.last_seen_batch)"
_SIGHTINGS = "(SELECT count(*) FROM scanner_sighting s WHERE s.result_id = r.id)"
SORTS = {
    "severity": _ORDER,
    "title": "lower(r.title)",
    "target": "lower(r.target)",
    "tool": "r.tool",
    "seen": _SIGHTINGS,
    "last_seen": "r.last_seen_at",
}
_SELECT = (
    "SELECT r.*, a.identity_key AS asset, " + _LATEST + " AS in_latest_import,"
    f" {_SEEN_AGAIN} AS seen_since_decision, {_SIGHTINGS} AS sightings {FROM}"
)


def _view(ctx: ServiceContext, engagement_id: str, action: str) -> str:
    eng = ctx.engagement(engagement_id)
    ctx.require(Permission.VIEW, action=action, subject_type="scanner_result", engagement_id=eng.id)
    return eng.id


def _item(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["cve_ids"] = json.loads(d["cve_ids"])
    d["fingerprint_fields"] = json.loads(d["fingerprint_fields"])
    d["in_latest_import"] = bool(d["in_latest_import"])
    d["seen_since_decision"] = bool(d["seen_since_decision"])
    d["cvss"] = obl.rating(d["cvss_vector"])
    return d


_LIST_FIELDS = (
    *("id", "tool", "rule_id", "matcher", "title", "severity", "cvss", "cwe_id", "cve_ids"),
    *("target", "asset", "interface_id", "operation_id", "status", "in_latest_import"),
    *("seen_since_decision", "sightings", "first_seen_at", "last_seen_at"),
)


def result_where(
    *,
    status: str | None = None,
    severity: str | None = None,
    tool: str | None = None,
    latest: bool | None = None,
    again: bool = False,
) -> tuple[list[str], list[Any]]:
    """Conditions on FROM and their bound values. ``severity`` takes several, comma-separated;
    ``latest`` filters on the tool's latest import; ``again``: reported after the decision."""
    clauses: list[str] = []
    params: list[Any] = []
    if status is not None:
        if status not in STATUSES:
            raise ValidationFailed("unknown status", allowed=list(STATUSES))
        clauses.append("r.status = ?")
        params.append(status)
    if severity is not None:
        wanted = severity.split(",")
        if not {*wanted} <= {*SEVERITIES, "unknown"}:
            raise ValidationFailed("unknown severity", allowed=[*SEVERITIES, "unknown"])
        marks = ", ".join("?" * len(wanted))
        clauses.append(f"coalesce(r.severity, 'unknown') IN ({marks})")
        params += wanted
    if tool is not None:
        clauses.append("r.tool = ?")
        params.append(tool[:100])
    if latest is not None:
        clauses.append(_LATEST if latest else f"NOT {_LATEST}")
    if again:
        clauses.append(_SEEN_AGAIN)
    return clauses, params


def list_results(
    ctx: ServiceContext,
    engagement_id: str,
    *,
    status: str | None = None,
    severity: str | None = None,
    tool: str | None = None,
    latest: bool | None = None,
    again: bool = False,
    sort: str | None = None,
    after: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Results with the most severe first, unless ``sort`` says otherwise."""
    eid = _view(ctx, engagement_id, "scanner_result.list")
    clauses, params = result_where(
        status=status, severity=severity, tool=tool, latest=latest, again=again
    )
    clauses.insert(0, "r.engagement_id = ?")
    params.insert(0, eid)
    position, ordering = paging.clauses(*paging.order(sort, SORTS, "severity"), "r.id", FROM)
    counts = {
        r[0]: r[1]
        for r in ctx.conn.execute(
            "SELECT status, count(*) FROM scanner_result WHERE engagement_id = ? GROUP BY 1", (eid,)
        )
    }
    if after is not None:
        clauses.append(position)
        params += [after, eid]
    lim = max(1, min(int(limit), MAX_LIMIT))
    where = " AND ".join(clauses)  # fixed clause strings only; values are bound
    rows = ctx.conn.execute(
        f"{_SELECT} WHERE {where}{ordering} LIMIT ?", (*params, lim + 1)
    ).fetchall()
    items = [{k: v for k, v in _item(r).items() if k in _LIST_FIELDS} for r in rows[:lim]]
    return {
        "items": items,
        "next_cursor": items[-1]["id"] if len(rows) > lim else None,
        "limit": lim,
        "counts": {s: counts.get(s, 0) for s in STATUSES},
        "notice": NOTICE,
    }


def get_result(ctx: ServiceContext, engagement_id: str, result_id: str) -> dict[str, Any]:
    """One result with every sighting, its evidence, and why rows were treated as the same."""
    eid = _view(ctx, engagement_id, "scanner_result.get")
    row = ctx.conn.execute(
        _SELECT + " WHERE r.id = ? AND r.engagement_id = ?", (result_id, eid)
    ).fetchone()
    if row is None:
        raise NotFound("scanner result not found")
    out = _item(row)
    out["sightings"] = [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT s.import_batch_id, b.source_name, b.created_at AS imported_at, s.severity,"
            " x.observed_at, s.source_record_id FROM scanner_sighting s"
            " JOIN import_batch b ON b.id = s.import_batch_id"
            " JOIN source_record x ON x.id = s.source_record_id"
            " WHERE s.result_id = ? ORDER BY b.created_at, b.id, x.source_index LIMIT 200",
            (result_id,),
        )
    ]
    out["evidence"] = [
        r[0]
        for r in ctx.conn.execute(
            "SELECT e.id FROM scanner_sighting s JOIN evidence_artifact e"
            " ON e.source_record_id = s.source_record_id"
            " WHERE s.result_id = ? ORDER BY e.id DESC LIMIT 50",
            (result_id,),
        )
    ]
    out["findings"] = [
        r[0]
        for r in ctx.conn.execute(
            "SELECT finding_id FROM finding_link WHERE target_id = ? AND engagement_id = ?"
            " AND link_type = 'scanner_result' ORDER BY 1",
            (result_id, eid),
        )
    ]
    # The same check on the same place passed in a later file. That closes nothing.
    out["passed_later"] = [
        dict(r)
        for r in ctx.conn.execute(
            "SELECT DISTINCT e.id AS evidence_id, b.source_name, b.created_at AS imported_at"
            " FROM scanner_sighting s JOIN source_record x ON x.id = s.source_record_id"
            " JOIN source_record y ON y.engagement_id = x.engagement_id"
            "  AND y.source_key = x.source_key AND y.id != x.id"
            " JOIN import_batch b ON b.id = y.import_batch_id"
            " JOIN import_batch last ON last.id = ?"
            " JOIN evidence_artifact e ON e.source_record_id = y.id AND e.kind = 'cloud_check'"
            " WHERE s.result_id = ? AND b.adapter = ? AND (b.created_at, b.id) >"
            " (last.created_at, last.id) AND CASE WHEN json_valid(e.content)"
            " THEN json_extract(e.content, '$.check.verdict') END = 'pass'"
            " ORDER BY b.created_at DESC LIMIT 20",
            (out["last_seen_batch"], result_id, out["adapter"]),
        )
    ]
    out["notice"] = NOTICE
    return out


def summary(ctx: ServiceContext, engagement_id: str) -> dict[str, Any]:
    """Counts for the brief and reports."""
    eid = _view(ctx, engagement_id, "scanner_result.summary")
    rows = ctx.conn.execute(
        "SELECT r.tool, r.status, coalesce(r.severity, 'unknown') AS severity, "  # noqa: S608 - constants
        + _LATEST
        + " AS latest, count(*) AS n FROM scanner_result r WHERE r.engagement_id = ?"
        " GROUP BY 1, 2, 3, 4",
        (eid,),
    ).fetchall()
    by_status = dict.fromkeys(STATUSES, 0)
    new_by_severity = dict.fromkeys((*SEVERITIES, "unknown"), 0)
    not_latest = 0
    for r in rows:
        by_status[r["status"]] += r["n"]
        if r["status"] == "new":
            new_by_severity[r["severity"]] += r["n"]
        not_latest += 0 if r["latest"] else r["n"]
    return {
        "tools": sorted({r["tool"] for r in rows}),
        "total": sum(by_status.values()),
        "by_status": by_status,
        "new_by_severity": new_by_severity,
        "not_in_latest_import": not_latest,
    }


# ------------------------------------------------------------------ decisions


_VERB = {"new": "reopen", "dismissed": "dismiss", "promoted": "promote"}


def _decide(
    ctx: ServiceContext,
    eid: str,
    ids: list[str],
    status: str,
    reason: str,
    allowed: tuple[str, ...],
) -> None:
    """Change every result or none. Must run inside ``ctx.write()``."""
    for rid in ids:
        row = ctx.conn.execute(
            "SELECT status FROM scanner_result WHERE id = ? AND engagement_id = ?", (rid, eid)
        ).fetchone()
        if row is None:
            raise NotFound("scanner result not found", result_id=rid[:64])
        if row["status"] not in allowed:
            raise Conflict(f"scanner result is already {row['status']}", result_id=rid)
        decided = status != "new"
        ctx.conn.execute(
            "UPDATE scanner_result SET status = ?, reason = ?, decided_at = ?, decided_by = ?,"
            " decided_batch = CASE WHEN ? THEN last_seen_batch END, row_version = row_version + 1"
            " WHERE id = ?",
            (
                status,
                reason,
                now_text() if decided else None,
                ctx.actor.id if decided else None,
                int(decided),
                rid,
            ),
        )
        ctx.audit(
            action=f"scanner_result.{_VERB[status]}",
            subject_type="scanner_result",
            subject_id=rid,
            engagement_id=eid,
        )


def _batch(ids: list[str]) -> list[str]:
    ids = list(dict.fromkeys(ids))
    if not 1 <= len(ids) <= MAX_BATCH:
        raise ValidationFailed(f"choose 1 to {MAX_BATCH} scanner results")
    return ids


def dismiss(ctx: ServiceContext, engagement_id: str, ids: list[str], reason: str) -> dict[str, Any]:
    """Set results aside with a reason. They stay recorded and later sightings still count."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="scanner_result.dismiss",
        subject_type="scanner_result",
        engagement_id=eng.id,
    )
    reason = ctx.scrub(reason.strip())[:2000]
    if not reason:
        raise ValidationFailed("dismissing a scanner result needs a reason")
    ids = _batch(ids)
    with ctx.write():
        _decide(ctx, eng.id, ids, "dismissed", reason, ("new",))
    return {"dismissed": ids}


def reopen(ctx: ServiceContext, engagement_id: str, ids: list[str]) -> dict[str, Any]:
    """Undo a dismissal, or a promotion whose findings were all rejected."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="scanner_result.reopen",
        subject_type="scanner_result",
        engagement_id=eng.id,
    )
    ids = _batch(ids)
    with ctx.write() as conn:
        for rid in ids:
            if conn.execute(
                "SELECT 1 FROM finding_link l JOIN finding f ON f.id = l.finding_id"
                " WHERE l.target_id = ? AND l.link_type = 'scanner_result'"
                " AND l.engagement_id = ? AND f.status != 'rejected'",
                (rid, eng.id),
            ).fetchone():
                raise Conflict("a finding that is not rejected uses this result", result_id=rid)
        _decide(ctx, eng.id, ids, "new", "", ("dismissed", "promoted"))
    return {"reopened": ids}


def promote(ctx: ServiceContext, engagement_id: str, ids: list[str]) -> dict[str, Any]:
    """Make one draft finding from results. It carries what the scanner said, marked as such."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.REVIEW,
        action="scanner_result.promote",
        subject_type="scanner_result",
        engagement_id=eng.id,
    )
    results = [get_result(ctx, eng.id, rid) for rid in _batch(ids)]
    order = (*SEVERITIES, None)
    results.sort(key=lambda r: order.index(r["severity"]))
    lead = results[0]
    places = "\n".join(f"- {r['target']}" for r in results[:MAX_PLACES])
    if len(results) > MAX_PLACES:
        places += f"\n- and {len(results) - MAX_PLACES} more (see the linked scanner results)"
    description = (
        f"Reported by {lead['tool']} (rule {lead['rule_id']}), not yet tested by a person.\n\n"
        f"Reported at:\n{places}"
    )
    if lead["description"]:
        description += f"\n\nDescription from the scanner:\n{lead['description']}"
    with ctx.write() as conn:
        f = obl.create_finding(
            ctx,
            eng.id,
            obl.FindingInput(
                title=lead["title"],
                description=description,
                remediation=lead["remediation"],
                severity=lead["severity"],
                severity_basis=f"Severity reported by {lead['tool']}; not reviewed.",
                cvss_vector=lead["cvss"]["vector"] if lead["cvss"] else None,
                cwe_id=lead["cwe_id"],
                evidence_ids=[r["evidence"][0] for r in results if r["evidence"]],
            ),
        )
        conn.executemany(
            "INSERT INTO finding_link(engagement_id, finding_id, link_type, target_id, created_at,"
            " created_by) VALUES (?, ?, 'scanner_result', ?, ?, ?)",
            [(eng.id, f["id"], r["id"], now_text(), ctx.actor.id) for r in results],
        )
        _decide(ctx, eng.id, [r["id"] for r in results], "promoted", "", ("new",))
    return obl.get_finding(ctx, eng.id, f["id"])
