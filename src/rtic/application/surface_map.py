"""The surface map: one tree from the engagement over assets, services and operations down to
parameters, findings and evidence, with the state of the work on every node.

A graph stops being readable at around fifty nodes, so the server decides what is drawn:

- Siblings of one type and one state become a group. A group states how many records it stands for.
- A record with a finding, or one that somebody searched for, is never put into a group.
- Counts on a node cover everything below it, drawn or not.

Nothing disappears silently: what is not drawn is a number on a node that can be opened.
"""

from __future__ import annotations

import re
import sqlite3
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.application.inventory import UNTRUSTED_NOTICE, node_labels
from rtic.domain.enums import Permission
from rtic.domain.ids import is_id
from rtic.errors import NotFound, ValidationFailed

GROUP_MIN = 5  # this many look-alike siblings become one group
PART = 60  # members of a group that open at once
AUTO_NODES = 50  # nodes drawn before anybody opened anything
AUTO_WITH_FINDINGS = 150  # the way to a finding opens beyond that
MAX_NODES = 400
MAX_OPENED = 60
MAX_FOUND = 20

SEVERITIES = ("critical", "high", "medium", "low", "informational")
# The state that needs attention most names a node and its group.
_ATTENTION = ("stale", "blocked", "open", "unknown", "concluded", "reviewed", "not_applicable")
_TYPES = {
    "ast": "asset",
    "ifc": "interface",
    "opr": "operation",
    "ent": "entity",
    "prm": "parameter",
    "fnd": "finding",
    "evd": "evidence",
}
_ORDER = ("finding", "asset", "interface", "operation", "entity", "parameter", "evidence")
_GROUP_ID = re.compile(r"grp:([a-z]{3}_[0-9A-Z]{26}):([a-z]+):([a-z_]+):([0-9]{1,7})")
_LINKS = {
    "supporting_evidence": "supporting evidence",
    "contradicting_evidence": "contradicting evidence",
}


@dataclass
class _Data:
    """What the whole engagement looks like, without labels."""

    parent: dict[str, str] = field(default_factory=dict)
    children: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    counts: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    results: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    below: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # findings
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    proof: dict[str, list[tuple[str, str]]] = field(default_factory=lambda: defaultdict(list))
    also_at: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))

    def up(self, record: str) -> list[str]:
        """The records above this one, nearest first."""
        out: list[str] = []
        seen = {record}
        while (above := self.parent.get(record)) is not None and above not in seen:
            out.append(above)
            seen.add(above)
            record = above
        return out


def _collect(conn: sqlite3.Connection, eid: str) -> _Data:
    d = _Data()
    # Parameters are many and have no state of their own; they are read when somebody opens one.
    for child, parent in conn.execute(
        "SELECT dst_id, src_id FROM relationship WHERE engagement_id = ?"
        " AND dst_type IN ('asset', 'interface', 'operation', 'entity')"
        " AND rel_type IN ('contains', 'exposes') ORDER BY id",
        (eid,),
    ):
        d.parent.setdefault(child, parent)
    for (asset,) in conn.execute("SELECT id FROM asset WHERE engagement_id = ?", (eid,)):
        d.parent.setdefault(asset, eid)
    for child, parent in d.parent.items():
        d.children[parent].append(child)

    def add_up(record: str, amount: int, state: str | None = None) -> None:
        for r in (record, *d.up(record)):
            if state is None:
                d.results[r] += amount
            else:
                d.counts[r][state] = d.counts[r].get(state, 0) + amount

    for record, state, n in conn.execute(
        "SELECT o.subject_id, " + obl.STATE_SQL + ", count(*) FROM assessment_obligation o"  # noqa: S608 - constant fragment
        " WHERE o.engagement_id = ? GROUP BY 1, 2",
        (eid,),
    ):
        add_up(record, n, state)
    for record, n in conn.execute(
        "SELECT coalesce(operation_id, interface_id, asset_id), count(*) FROM scanner_result"
        " WHERE engagement_id = ? AND status = 'new' GROUP BY 1",
        (eid,),
    ):
        add_up(record, n)
    _collect_findings(conn, eid, d)
    return d


def _collect_findings(conn: sqlite3.Connection, eid: str, d: _Data) -> None:
    for r in conn.execute(
        "SELECT id, title, severity, status FROM finding WHERE engagement_id = ?"
        " AND status != 'rejected' ORDER BY id",
        (eid,),
    ):
        d.findings[r["id"]] = dict(r)
    places: dict[str, list[str]] = defaultdict(list)
    for fid, place in conn.execute(
        "SELECT l.finding_id, o.subject_id FROM finding_link l"
        " JOIN attempt a ON a.id = l.target_id JOIN assessment_obligation o"
        " ON o.id = a.obligation_id"
        " WHERE l.engagement_id = ? AND l.link_type = 'derived_from_attempt'"
        " UNION SELECT l.finding_id, coalesce(r.operation_id, r.interface_id, r.asset_id)"
        " FROM finding_link l JOIN scanner_result r ON r.id = l.target_id"
        " WHERE l.engagement_id = ? AND l.link_type = 'scanner_result' ORDER BY 1, 2",
        (eid, eid),
    ):
        places[fid].append(place)
    for fid, link, evidence in conn.execute(
        "SELECT finding_id, link_type, target_id FROM finding_link WHERE engagement_id = ?"
        " AND link_type IN ('supporting_evidence', 'contradicting_evidence') ORDER BY 2 DESC, 3",
        (eid,),
    ):
        d.proof[fid].append((evidence, _LINKS[link]))
    for fid in d.findings:
        # The first place holds the node; the others are named on it. A finding that no result
        # supports yet has no place, so it hangs on the engagement.
        first, *others = places.get(fid) or [eid]
        d.parent[fid] = first
        d.also_at[fid] = others
        for place in (first, *others):
            for r in (place, *d.up(place)):
                d.below[r].add(fid)


def _worst(d: _Data, ids: Iterable[str]) -> str | None:
    have = {d.findings[i]["severity"] for i in ids}
    return next((s for s in SEVERITIES if s in have), None)


def _state(counts: dict[str, int]) -> str:
    return next((s for s in _ATTENTION if counts.get(s)), "none")


def _valid(ids: Sequence[str]) -> set[str]:
    return {i for i in ids[:MAX_OPENED] if is_id(i) or _GROUP_ID.fullmatch(i)}


class _Drawing:
    def __init__(
        self, conn: sqlite3.Connection, eid: str, opened: set[str], closed: set[str], show: set[str]
    ) -> None:
        self.conn, self.eid = conn, eid
        self.opened, self.closed = opened, closed
        self.d = _collect(conn, eid)
        self.show = {i for i in show if self._known(i)}
        self.on_the_way = {r for i in self.show for r in self._above(i)}
        self.nodes: list[dict[str, Any]] = []
        self.full = False

    def _known(self, record: str) -> bool:
        if record in self.d.parent or record in self.d.findings or record == self.eid:
            return True
        return bool(self._above(record))

    def _above(self, record: str) -> list[str]:
        """Like ``_Data.up``, also for records that are only read on demand."""
        if record[:3] == "prm":
            row = self.conn.execute(
                "SELECT operation_id FROM parameter WHERE id = ? AND engagement_id = ?",
                (record, self.eid),
            ).fetchone()
            return [row[0], *self.d.up(row[0])] if row else []
        return self.d.up(record)

    def _kids(self, record: str) -> list[str]:
        d = self.d
        if record[:3] == "opr":
            kids = [
                r[0]
                for r in self.conn.execute(
                    "SELECT id FROM parameter WHERE operation_id = ? AND engagement_id = ?"
                    " ORDER BY id",
                    (record, self.eid),
                )
            ]
        elif record[:3] == "fnd":
            return [e for e, _ in d.proof.get(record, [])]
        else:
            kids = list(d.children.get(record, ()))
        return [f for f in d.findings if d.parent[f] == record] + kids

    def _node(self, record: str, parent: str | None, children: int) -> dict[str, Any]:
        d = self.d
        node: dict[str, Any] = {
            "id": record,
            "type": "engagement" if record == self.eid else _TYPES[record[:3]],
            "parent": parent,
            "children": children,
            "open": False,
            "counts": dict(d.counts.get(record, {})),
            "results": d.results.get(record, 0),
        }
        node["state"] = _state(node["counts"])
        if below := d.below.get(record):
            node["findings"] = {"count": len(below), "worst": _worst(d, below)}
        if record in d.findings:
            f = d.findings[record]
            node |= {"severity": f["severity"], "status": f["status"]}
            if d.also_at[record]:
                node["also_at"] = d.also_at[record][:20]
        return node

    def _group(self, parent: str, kind: str, state: str, members: list[str], start: int) -> Any:
        counts: dict[str, int] = {}
        for m in members[start:]:
            for s, n in self.d.counts.get(m, {}).items():
                counts[s] = counts.get(s, 0) + n
        left = len(members) - start
        return {
            "id": f"grp:{parent}:{kind}:{state}:{start}",
            "type": "group",
            "of": kind,
            "state": state,
            "members": left,
            "rest": start > 0,
            "parent": parent,
            "children": left,
            "open": False,
            "counts": counts,
            "results": sum(self.d.results.get(m, 0) for m in members[start:]),
        }

    def _below(self, record: str) -> list[tuple[dict[str, Any], list[str]]]:
        """The nodes directly under a record. A group comes with its members."""
        alike: dict[tuple[str, str], list[str]] = defaultdict(list)
        out: list[tuple[dict[str, Any], list[str]]] = []
        for kid in self._kids(record):
            kind = _TYPES[kid[:3]]
            state = _state(self.d.counts.get(kid, {}))
            alone = kid in self.d.findings or kid in self.d.below
            if alone or kid in self.show or kid in self.on_the_way:
                out.append((self._node(kid, record, len(self._kids(kid))), []))
            else:
                alike[kind, state].append(kid)
        for (kind, state), members in alike.items():
            if len(members) >= (2 if kind == "parameter" else GROUP_MIN):
                out.append((self._group(record, kind, state, members, 0), members))
            else:
                out += [(self._node(m, record, len(self._kids(m))), []) for m in members]
        return out

    def _wants_open(self, node: dict[str, Any]) -> bool | None:
        """True or False if somebody decided, None if the map decides."""
        if node["id"] in self.closed:
            return False
        if node["id"] in self.opened or node["id"] in self.on_the_way:
            return True
        if node["type"] == "operation":
            return None if any(self.d.parent[f] == node["id"] for f in self.d.findings) else False
        return None if node["type"] not in ("group", "finding") else False

    def draw(self, root: str) -> None:
        first = self._node(root, None, len(self._kids(root)))
        self.nodes.append(first)
        level: list[tuple[dict[str, Any], list[str]]] = [(first, [])]
        # Level by level, so that the upper levels are complete before deeper ones open.
        while level:
            following: list[tuple[dict[str, Any], list[str]]] = []
            for node, members in level:
                wants = self._wants_open(node)
                if node is first and wants is None:
                    wants = True
                if node is first and node["type"] in ("operation", "finding"):
                    wants = node["id"] not in self.closed
                if not node["children"] or wants is False:
                    continue
                kids = self._members(node, members) if members else self._below(node["id"])
                size = len(self.nodes) + len(kids)
                budget = AUTO_WITH_FINDINGS if "findings" in node else AUTO_NODES
                if wants is None and size > budget:
                    continue
                if size > MAX_NODES:
                    self.full = True
                    continue
                node["open"] = True
                self.nodes += [k for k, _ in kids]
                following += kids
            level = following

    def _members(
        self, group: dict[str, Any], members: list[str]
    ) -> list[tuple[dict[str, Any], list[str]]]:
        start = int(group["id"].rpartition(":")[2])
        if start == 0:
            names = self._labels(members)
            members.sort(key=lambda m: (names.get(m, m), m))
        part = members[start : start + PART]
        out = [(self._node(m, group["id"], len(self._kids(m))), list[str]()) for m in part]
        if start + PART < len(members):
            parent, kind, state = group["id"].split(":")[1:4]
            rest = self._group(parent, kind, state, members, start + PART)
            out.append(({**rest, "parent": group["id"]}, members))
        return out

    def _labels(self, ids: Iterable[str]) -> dict[str, str]:
        ids = list(ids)
        out = node_labels(self.conn, self.eid, ids)
        for i in ids:
            if i in self.d.findings:
                out[i] = self.d.findings[i]["title"]
            elif i == self.eid:
                row = self.conn.execute("SELECT name FROM engagement WHERE id = ?", (i,)).fetchone()
                out[i] = row[0]
            elif i[:3] == "evd":
                row = self.conn.execute(
                    "SELECT e.kind, b.source_name FROM evidence_artifact e JOIN import_batch b"
                    " ON b.id = e.import_batch_id WHERE e.id = ? AND e.engagement_id = ?",
                    (i, self.eid),
                ).fetchone()
                out[i] = f"{row[0].replace('_', ' ')} from {row[1]}" if row else i
        return out

    def finish(self, trail: list[str]) -> list[dict[str, Any]]:
        """Names for everything drawn, and siblings in a steady order."""
        links = {e: how for f in self.d.proof for e, how in self.d.proof[f]}
        records = [n for n in self.nodes if n["type"] != "group"]
        others = [o for n in records for o in n.get("also_at", ())]
        names = self._labels([*(n["id"] for n in records), *trail, *others])
        for n in records:
            n["label"] = names.get(n["id"], n["id"])
            if n["type"] == "evidence":
                n["relation"] = links.get(n["id"], "")
            elif n["type"] == "interface":
                row = self.conn.execute(
                    "SELECT service_name, product, version FROM interface WHERE id = ?", (n["id"],)
                ).fetchone()
                n["service"] = " ".join(x for x in row if x)[:200]
            if "also_at" in n:
                n["also_at"] = [{"id": o, "label": names.get(o, o)} for o in n["also_at"]]
        for n in self.nodes:
            if n["type"] == "group":
                n["label"] = f"{n['members']} {'more ' if n['rest'] else ''}{n['of']}"
        below: dict[str | None, list[dict[str, Any]]] = defaultdict(list)
        for n in self.nodes:
            below[n["parent"]].append(n)
        out: list[dict[str, Any]] = []

        def walk(node: dict[str, Any], level: int) -> None:
            out.append({**node, "level": level})
            kids = below.get(node["id"], [])
            kids.sort(key=_sibling_order)
            for k in kids:
                walk(k, level + 1)

        walk(self.nodes[0], 0)
        self.nodes = out
        return [
            {
                "id": t,
                "type": "engagement" if t == self.eid else _TYPES[t[:3]],
                "label": names.get(t, t),
            }
            for t in trail
        ]


def _sibling_order(n: dict[str, Any]) -> tuple[Any, ...]:
    group = n["type"] == "group"
    severity = n.get("severity")
    return (
        bool(n.get("rest")),
        _ORDER.index(n["of"] if group else n["type"]),
        group,
        SEVERITIES.index(severity) if severity else len(SEVERITIES),
        _ATTENTION.index(n["state"]) if group and n["state"] in _ATTENTION else 0,
        n["label"],
        n["id"],
    )


def _open(ctx: ServiceContext, engagement_id: str) -> str:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="surface.map", subject_type="inventory", engagement_id=eng.id
    )
    return eng.id


def surface_map(
    ctx: ServiceContext,
    engagement_id: str,
    *,
    root: str | None = None,
    opened: Sequence[str] = (),
    closed: Sequence[str] = (),
    show: Sequence[str] = (),
) -> dict[str, Any]:
    """The tree under ``root`` (default: the engagement), depth first, parents before children."""
    eid = _open(ctx, engagement_id)
    drawing = _Drawing(ctx.conn, eid, _valid(opened), _valid(closed), _valid(show))
    root = root or eid
    if not is_id(root) or (root != eid and root[:3] not in _TYPES) or not drawing._known(root):
        raise NotFound("record not found in this engagement", record_id=root[:64])
    drawing.draw(root)
    trail = drawing.finish(drawing._above(root)[::-1])
    return {
        "root": root,
        "trail": trail,
        "nodes": drawing.nodes,
        "states": obl.STATE_DEFINITIONS,
        "full": drawing.full,
        "notice": UNTRUSTED_NOTICE,
    }


_FIND_SQL = " UNION ALL ".join(
    f"SELECT id, {rank} AS rank, {text} AS label FROM {table}"  # noqa: S608 - constants below
    f" WHERE engagement_id = :eid{extra} AND instr(lower({text}), :q) > 0"
    for rank, (table, text, extra) in enumerate(
        (
            ("finding", "title", " AND status != 'rejected'"),
            ("asset", "identity_key", ""),
            (
                "interface",
                "identity_key || ' ' || coalesce(service_name, '') || ' ' || coalesce(product, '')",
                "",
            ),
            (
                "operation",
                "method || ' ' || path || ' ' || coalesce(graphql_operation_name, '')",
                "",
            ),
            ("entity", "object_type || ' ' || name", ""),
            ("parameter", "location || ' ' || name", ""),
        )
    )
)


def find(ctx: ServiceContext, engagement_id: str, query: str) -> dict[str, Any]:
    """Records whose name contains the text. Results can be shown in the map."""
    eid = _open(ctx, engagement_id)
    q = query.strip().lower()
    if not 2 <= len(q) <= 200:
        raise ValidationFailed("search needs 2 to 200 characters")
    rows = ctx.conn.execute(
        "SELECT * FROM (" + _FIND_SQL + ")"  # noqa: S608 - constant fragments; values are bound
        " ORDER BY rank, length(label), label, id LIMIT :n",
        {"eid": eid, "q": q, "n": MAX_FOUND + 1},
    ).fetchall()
    return {
        "items": [
            {"id": r["id"], "type": _TYPES[r["id"][:3]], "label": r["label"].strip()[:200]}
            for r in rows[:MAX_FOUND]
        ],
        "more": len(rows) > MAX_FOUND,
        "notice": UNTRUSTED_NOTICE,
    }
