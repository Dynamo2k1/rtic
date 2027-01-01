"""Views of a list: filters and a sort order under a name, with the number of rows they open.

Built-in views are there from the first import on. Saved ones belong to the workspace, so they
work in every engagement; that is why a view cannot hold the ID of one record.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from typing import Any

from rtic.application import obligations as obl
from rtic.application import paging
from rtic.application import scanner_results as sr
from rtic.application.context import ServiceContext
from rtic.domain.clock import now_text
from rtic.domain.enums import Permission
from rtic.domain.ids import new_id
from rtic.errors import Conflict, NotFound, ValidationFailed

MAX_VIEWS = 30  # saved views per list
MAX_NAME = 60

_DIMENSIONS = ("applicability", "execution", "outcome", "review")
_KEYS = {
    "matrix": {"set", "state", "freshness", "control", "sort", *_DIMENSIONS},
    "results": {"status", "severity", "tool", "latest", "again", "sort"},
}
_YES_NO = {"yes": True, "no": False}

BUILT_IN: dict[str, tuple[tuple[str, dict[str, str]], ...]] = {
    "matrix": (
        ("To review", {"execution": "completed", "review": "unreviewed"}),
        ("Stale", {"state": "stale"}),
        ("Not done", {"state": "open"}),
        ("Blocked", {"state": "blocked"}),
        ("Applicability unknown", {"state": "unknown"}),
        ("Issues observed", {"set": "issue_observed"}),
        ("Result without evidence", {"set": "completed_without_evidence"}),
    ),
    "results": (
        ("Not reviewed", {"status": "new"}),
        ("New, high or critical", {"status": "new", "severity": "critical,high"}),
        ("Seen again after a decision", {"again": "yes"}),
        ("Not in latest scan", {"latest": "no"}),
    ),
}


def arguments(page: str, query: dict[str, str]) -> dict[str, Any]:
    """The query of a view, as the arguments of the list it belongs to."""
    unknown = query.keys() - _KEYS[page]
    if unknown:
        raise ValidationFailed(
            "a view cannot hold this filter: it works in every engagement",
            filters=sorted(k[:40] for k in unknown),
            supported=sorted(_KEYS[page]),
        )
    args: dict[str, Any] = dict(query)
    if page == "results":
        for key in ("latest", "again"):
            if key in args:
                if args[key] not in _YES_NO:
                    raise ValidationFailed(f"{key} is yes or no")
                args[key] = _YES_NO[args[key]]
        return args
    args["filters"] = {k: args.pop(k) for k in _DIMENSIONS if k in args}
    for short, name in (("set", "coverage_set"), ("control", "control_id")):
        if short in args:
            args[name] = args.pop(short)
    return args


def _condition(page: str, query: dict[str, str]) -> tuple[str, list[Any]]:
    args = arguments(page, query)
    sort = args.pop("sort", None)
    where: Callable[..., tuple[list[str], list[Any]]]
    if page == "results":
        where, sorts, default = sr.result_where, sr.SORTS, "severity"
    else:
        where, sorts, default = obl.obligation_where, obl.OBL_SORTS, "id"
    paging.order(sort, sorts, default)  # refuses an unknown sort
    clauses, params = where(**args)
    return " AND ".join(clauses) or "1", params


def _page(page: str) -> str:
    if page not in _KEYS:
        raise ValidationFailed("unknown list", supported=sorted(_KEYS))
    return page


def list_views(ctx: ServiceContext, engagement_id: str, page: str) -> list[dict[str, Any]]:
    """Built-in views, then the saved ones, each with its number of rows in this engagement."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="saved_view.list", subject_type="saved_view", engagement_id=eng.id
    )
    views: list[dict[str, Any]] = [
        {"id": None, "name": name, "query": query, "built_in": True}
        for name, query in BUILT_IN[_page(page)]
    ]
    views += [
        {"id": r["id"], "name": r["name"], "query": json.loads(r["query"]), "built_in": False}
        for r in ctx.conn.execute(
            "SELECT id, name, query FROM saved_view WHERE workspace_id = ? AND page = ?"
            " ORDER BY name COLLATE NOCASE",
            (ctx.workspace.id, page),
        )
    ]
    sums, params = [], []
    for v in views:
        condition, values = _condition(page, v["query"])
        sums.append(f"coalesce(sum(CASE WHEN {condition} THEN 1 ELSE 0 END), 0)")
        params += values
    source, row = (sr.FROM, "r") if page == "results" else (obl.OBL_FROM, "o")
    counts = ctx.conn.execute(  # one pass over the list; conditions are fixed strings
        f"SELECT {', '.join(sums)} {source} WHERE {row}.engagement_id = ?",
        (*params, eng.id),
    ).fetchone()
    return [{**v, "count": n} for v, n in zip(views, counts, strict=True)]


def save_view(ctx: ServiceContext, page: str, name: str, query: dict[str, str]) -> dict[str, Any]:
    ctx.require(Permission.EDIT, action="saved_view.save", subject_type="saved_view")
    name = ctx.scrub(" ".join(name.split()))
    if not 1 <= len(name) <= MAX_NAME:
        raise ValidationFailed(f"a view needs a name of 1 to {MAX_NAME} characters")
    _condition(_page(page), query)
    if not query:
        raise ValidationFailed("choose a filter or a sort order first")
    taken = Conflict("a view with this name exists", name=name)
    if name.casefold() in {n.casefold() for n, _ in BUILT_IN[page]}:
        raise taken
    view = {"id": new_id("viw"), "name": name, "query": dict(sorted(query.items()))}
    with ctx.write() as conn:
        n = conn.execute(
            "SELECT count(*) FROM saved_view WHERE workspace_id = ? AND page = ?",
            (ctx.workspace.id, page),
        ).fetchone()[0]
        if n >= MAX_VIEWS:
            raise ValidationFailed(f"at most {MAX_VIEWS} saved views per list: delete one first")
        try:
            conn.execute(
                "INSERT INTO saved_view(id, workspace_id, page, name, query, created_at,"
                " created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    *(view["id"], ctx.workspace.id, page, name),
                    *(json.dumps(view["query"]), now_text(), ctx.actor.id),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise taken from exc
        ctx.audit(
            action="saved_view.save",
            subject_type="saved_view",
            subject_id=str(view["id"]),
            engagement_id=None,
            detail={"page": page},
        )
    return {**view, "built_in": False}


def delete_view(ctx: ServiceContext, view_id: str) -> None:
    """Forget a name. No record changes."""
    ctx.require(
        Permission.EDIT, action="saved_view.delete", subject_type="saved_view", subject_id=view_id
    )
    with ctx.write() as conn:
        gone = conn.execute(
            "DELETE FROM saved_view WHERE id = ? AND workspace_id = ?", (view_id, ctx.workspace.id)
        ).rowcount
        if not gone:
            raise NotFound("saved view not found")
        ctx.audit(
            action="saved_view.delete",
            subject_type="saved_view",
            subject_id=view_id,
            engagement_id=None,
        )
