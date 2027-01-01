"""A framework as a checklist: for each item, the planned checks that refer to it and their state.

An item that no planned check refers to is "not in the plan". That is not the same as "not done":
nobody has even decided to look at it. Lists of items come with RTIC (``methodology/checklists``).
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.domain.enums import Permission
from rtic.errors import ValidationFailed
from rtic.methodology.packs import builtin_packs

NOTICE = (
    "Counts the checks of your plan that refer to an item. A reference never means that the whole"
    " item was assessed."
)


def available() -> dict[str, Any]:
    """The checklists that come with RTIC, by short name."""
    root = resources.files("rtic.methodology").joinpath("checklists")
    return {
        e.name.removesuffix(".json"): json.loads(e.read_bytes())
        for e in sorted(root.iterdir(), key=lambda e: e.name)
        if e.name.endswith(".json")
    }


def checklist(ctx: ServiceContext, engagement_id: str, name: str) -> dict[str, Any]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="checklist.get", subject_type="coverage", engagement_id=eng.id
    )
    lists = available()
    if name not in lists:
        raise ValidationFailed("unknown checklist", supported=sorted(lists))
    spec = lists[name]
    by_item: dict[str, dict[str, dict[str, Any]]] = {}
    for r in ctx.conn.execute(
        "SELECT p.pack_id, p.version, t.control_id, t.title, t.refs,"  # noqa: S608 - constants only
        f" {obl.STATE_SQL} AS state, count(*) AS n,"
        " sum(o.applicability = 'applicable' AND o.outcome = 'issue_observed') AS issues"
        " FROM assessment_obligation o JOIN control_template t ON t.id = o.template_id"
        " JOIN control_pack p ON p.id = t.pack_row_id WHERE o.engagement_id = ?"
        " GROUP BY t.id, state ORDER BY p.pack_id, t.control_id, p.version",
        (eng.id,),
    ):
        for ref in json.loads(r["refs"]):
            if (ref["framework"], ref.get("version")) != (spec["framework"], spec["version"]):
                continue
            control = by_item.setdefault(ref["id"], {}).setdefault(
                f"{r['pack_id']}/{r['control_id']}",
                {
                    "pack_id": r["pack_id"],
                    "control_id": r["control_id"],
                    "title": r["title"],
                    "counts": dict.fromkeys(obl.STATES, 0),
                    "issues": 0,
                },
            )
            control["counts"][r["state"]] += r["n"]
            control["issues"] += r["issues"]
    groups, planned, missing = [], 0, 0
    for group in spec["groups"]:
        items = []
        for item in group["items"]:
            controls = list(by_item.get(item["id"], {}).values())
            planned += bool(controls)
            missing += not controls
            items.append(
                {
                    **item,
                    "controls": controls,
                    "counts": {s: sum(c["counts"][s] for c in controls) for s in obl.STATES}
                    if controls
                    else None,
                    "issues": sum(c["issues"] for c in controls),
                }
            )
        groups.append({"title": group["title"], "items": items})
    return {
        "name": name,
        **{k: spec[k] for k in ("framework", "version", "title")},
        "available": {k: f"{v['framework']} {v['version']}" for k, v in lists.items()},
        "planned": planned,
        "not_planned": missing,
        # The built-in pack that plans every item of this list, if there is one.
        "pack": name if any(p.startswith(f"{name}-") for p in builtin_packs()) else None,
        "groups": groups,
        "states": obl.STATE_DEFINITIONS,
        "notice": NOTICE,
    }


def compact(ctx: ServiceContext, engagement_id: str, name: str) -> dict[str, Any]:
    """The form for agents and the terminal: non-zero counts, and the items nobody planned."""
    got = checklist(ctx, engagement_id, name)
    items = [i for g in got["groups"] for i in g["items"]]
    return {
        **{k: got[k] for k in ("framework", "version", "notice")},
        "planned": [
            {
                "id": i["id"],
                "title": i["title"],
                "controls": [c["control_id"] for c in i["controls"]],
                "counts": {k: n for k, n in i["counts"].items() if n},
                **({"issues_observed": i["issues"]} if i["issues"] else {}),
            }
            for i in items
            if i["counts"] is not None
        ],
        "not_planned": [i["id"] for i in items if i["counts"] is None],
    }
