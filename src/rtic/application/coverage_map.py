"""Where the gaps are: coverage by control and asset, and how it developed over time.

Both views use one partition of obligations into states (``obligations.STATE_SQL``), so the parts
always add up to the whole. There is deliberately no single score: work nobody did, and work whose
applicability nobody decided, stay visible as their own states.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.domain.enums import Permission
from rtic.domain.obligations import CONCLUSIVE, CURRENT_FRESHNESS

STATES = obl.STATES
MAX_ASSETS = 40
MAX_POINTS = 240
MAX_MARKS = 40

_SUBJECT_ASSET = (
    " LEFT JOIN operation op ON op.id = o.subject_id"
    " LEFT JOIN interface si ON si.id = COALESCE(op.interface_id, o.subject_id)"
    " LEFT JOIN entity en ON en.id = o.subject_id"
    " LEFT JOIN asset sa ON sa.id = COALESCE(si.asset_id, en.asset_id)"
)


def _where(
    ctx: ServiceContext, eid: str, pack: str | None, context: str | None
) -> tuple[str, list[Any]]:
    clauses, params = ["o.engagement_id = ?"], [eid]
    if pack:
        clause, value = obl.pack_clause(ctx, pack)
        clauses.append(clause)
        params.append(value)
    if context:
        clauses.append("c.label = ?")
        params.append(context)
    return " AND ".join(clauses), params


def _empty() -> dict[str, int]:
    return dict.fromkeys(STATES, 0)


def by_control(
    ctx: ServiceContext, engagement_id: str, *, pack: str | None = None, context: str | None = None
) -> list[dict[str, Any]]:
    """The compact form for agents and the terminal: non-zero counts per control."""
    rows = coverage_map(ctx, engagement_id, pack=pack, context=context)["controls"]
    return [
        {
            "control_id": r["control_id"],
            "title": r["title"],
            "counts": {k: n for k, n in r["counts"].items() if n},
            **({"issues_observed": r["issues"]} if r["issues"] else {}),
        }
        for r in rows
    ]


def coverage_map(
    ctx: ServiceContext, engagement_id: str, *, pack: str | None = None, context: str | None = None
) -> dict[str, Any]:
    """Obligation counts per state for each control, and for each control on each asset."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="coverage.map", subject_type="coverage", engagement_id=eng.id
    )
    where, params = _where(ctx, eng.id, pack, context)
    rows = ctx.conn.execute(  # fixed clause strings only; values are bound parameters
        "SELECT p.pack_id, p.version AS pack_version, t.control_id, t.title,"  # noqa: S608
        f" sa.id AS asset_id, sa.identity_key AS asset, {obl.STATE_SQL} AS state, count(*) AS n,"
        " sum(o.applicability = 'applicable' AND o.outcome = 'issue_observed') AS issues"
        " FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
        " JOIN control_pack p ON p.id = t.pack_row_id"
        " JOIN assessment_context c ON c.id = o.context_id"
        + _SUBJECT_ASSET
        + " WHERE "
        + where
        + " GROUP BY t.id, sa.id, state ORDER BY p.pack_id, p.version, t.control_id",
        params,
    ).fetchall()
    totals = _empty()
    controls: dict[tuple[str, str, str], dict[str, Any]] = {}
    assets: dict[str, dict[str, Any]] = {}
    for r in rows:
        totals[r["state"]] += r["n"]
        row = controls.setdefault(
            (r["pack_id"], r["pack_version"], r["control_id"]),
            {
                "pack_id": r["pack_id"],
                "pack_version": r["pack_version"],
                "control_id": r["control_id"],
                "title": r["title"],
                "counts": _empty(),
                "issues": 0,
                "cells": {},
            },
        )
        row["counts"][r["state"]] += r["n"]
        row["issues"] += r["issues"]
        cell = row["cells"].setdefault(r["asset_id"], {"counts": {}, "issues": 0})
        cell["counts"][r["state"]] = cell["counts"].get(r["state"], 0) + r["n"]
        cell["issues"] += r["issues"]
        a = assets.setdefault(r["asset_id"], {"id": r["asset_id"], "label": r["asset"], "open": 0})
        if r["state"] not in ("reviewed", "not_applicable"):
            a["open"] += r["n"]
    # The assets with the most unfinished work come first, so a cap hides the least important.
    ranked = sorted(assets.values(), key=lambda a: (-a["open"], a["label"] or ""))
    shown = ranked[:MAX_ASSETS]
    keep = {a["id"] for a in shown}
    for row in controls.values():
        row["cells"] = {k: v for k, v in row["cells"].items() if k in keep}
    return {
        "engagement_id": eng.id,
        "filters": {"pack": pack, "context": context},
        "states": obl.STATE_DEFINITIONS,
        "totals": totals,
        "controls": list(controls.values()),
        "assets": shown,
        "assets_omitted": len(ranked) - len(shown),
        "discovery_completeness": "unknown",
    }


def coverage_trend(
    ctx: ServiceContext, engagement_id: str, *, pack: str | None = None, context: str | None = None
) -> dict[str, Any]:
    """Burn-up replayed from the append-only obligation history (nothing is estimated)."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="coverage.trend", subject_type="coverage", engagement_id=eng.id
    )
    where, params = _where(ctx, eng.id, pack, context)
    scoped = (
        " FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
        " JOIN assessment_context c ON c.id = o.context_id"
    )
    # A repeat attempt with the same outcome changes no dimension, so attempts are replayed too.
    # They sort before the state changes they cause.
    events = ctx.conn.execute(
        "SELECT a.created_at AS at, 0 AS kind, a.rowid AS n, a.obligation_id AS oid,"  # noqa: S608
        " 'evidenced' AS dimension, CAST(EXISTS (SELECT 1 FROM attempt_evidence ae"
        " WHERE ae.attempt_id = a.id) AS TEXT) AS value"
        + scoped
        + " JOIN attempt a ON a.obligation_id = o.id AND a.status = 'recorded' WHERE "
        + where
        + " UNION ALL SELECT e.created_at, 1, e.seq, e.obligation_id, e.dimension, e.to_value"
        + scoped
        + " JOIN obligation_event e ON e.obligation_id = o.id WHERE "
        + where
        + " ORDER BY 1, 2, 3",
        (*params, *params),
    )
    points = _replay(events)
    return {
        "engagement_id": eng.id,
        "filters": {"pack": pack, "context": context},
        "points": _thin(points),
        "marks": _marks(ctx.conn, eng.id),
        "definitions": {
            "applicable": "Applicable obligations. Rises when imports or packs add work.",
            "completed": "Applicable obligations with a recorded conclusion, reviewed or not.",
            "reviewed": obl.STATE_DEFINITIONS["reviewed"]["meaning"],
            "stale": obl.STATE_DEFINITIONS["stale"]["meaning"],
        },
    }


_DEFAULT = {
    "applicability": "unknown",
    "execution": "not_assessed",
    "outcome": "unset",
    "review": "unreviewed",
    "freshness": "current",
    "evidenced": "0",
}
_CURRENT = {f.value for f in CURRENT_FRESHNESS}
_CONCLUSIVE = {o.value for o in CONCLUSIVE}


def _measures(o: dict[str, str]) -> tuple[bool, bool, bool, bool]:
    applicable = o["applicability"] == "applicable"
    completed = applicable and o["execution"] == "completed"
    current = o["freshness"] in _CURRENT
    reviewed = (
        completed
        and current
        and o["review"] == "accepted"
        and o["outcome"] in _CONCLUSIVE
        and o["evidenced"] == "1"
    )
    return applicable, completed, reviewed, applicable and not current


def _replay(events: Any) -> list[dict[str, Any]]:
    state: dict[str, dict[str, str]] = {}
    totals = [0, 0, 0, 0]
    points: list[dict[str, Any]] = []
    for r in events:
        o = state.get(r["oid"])
        before = _measures(o) if o else (False, False, False, False)
        if o is None:
            o = state[r["oid"]] = dict(_DEFAULT)
        o[r["dimension"]] = r["value"]
        for i, (was, now) in enumerate(zip(before, _measures(o), strict=True)):
            totals[i] += int(now) - int(was)
        point = dict(
            zip(("applicable", "completed", "reviewed", "stale"), totals, strict=True), at=r["at"]
        )
        if points and points[-1]["at"] == r["at"]:
            points[-1] = point  # one transaction, one step
        else:
            points.append(point)
    return points


def _thin(points: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the first point and the last one of each equal slice, so the end is always exact."""
    if len(points) <= MAX_POINTS:
        return points
    n = MAX_POINTS - 1
    return [points[0]] + [points[(i + 1) * (len(points) - 1) // n] for i in range(n)]


def _marks(conn: sqlite3.Connection, eid: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT 'scope' AS kind, approved_at AS at, 'Scope version ' || version_no AS label"
        " FROM scope_version WHERE engagement_id = ? AND approved_at IS NOT NULL"
        " UNION ALL SELECT 'import', created_at, source_name FROM import_batch"
        " WHERE engagement_id = ? ORDER BY 2 DESC LIMIT ?",
        (eid, eid, MAX_MARKS),
    ).fetchall()
    return [dict(r) for r in reversed(rows)]
