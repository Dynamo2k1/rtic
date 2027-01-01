"""The report as one HTML file (spec §13). A pure function: report data in, text out.

The file must be safe to open and to send. It has no script, loads nothing, links only to its own
sections, and carries a content policy that allows its one style block by hash. Every value goes
through ``esc``, which also makes invisible control and text-direction characters visible, so an
imported name cannot pass for another one.
"""

from __future__ import annotations

import base64
import hashlib
import html
import unicodedata
from collections.abc import Iterable, Sequence
from importlib.resources import files
from typing import Any

from rtic.domain.clock import parse_text

SEVERITIES = ("critical", "high", "medium", "low", "informational")
APPLICABLE = ("reviewed", "concluded", "stale", "blocked", "open")
DRAWN = (*APPLICABLE, "unknown")
SERIES = ("applicable", "completed", "reviewed", "stale")
MAX_EVENTS = 200


class Markup(str):
    """Text that is already HTML."""

    __slots__ = ()


def _visible(ch: str) -> str:
    if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Cs"):
        return ch
    if ch in "\u200c\u200d\u00ad":  # joiners and soft hyphens belong to ordinary words
        return ch
    return f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}"


def esc(value: Any) -> Markup:
    if isinstance(value, Markup):
        return value
    text = str("" if value is None else value).replace("\r\n", "\n")
    return Markup(html.escape("".join(map(_visible, text)), quote=True))


def tag(name: str, *children: Any, **attrs: Any) -> Markup:
    """One element. ``cls`` becomes class; underscores in names become hyphens."""
    parts = [
        f' {"class" if k == "cls" else k.rstrip("_").replace("_", "-")}="{esc(v)}"'
        for k, v in attrs.items()
        if v is not None
    ]
    return Markup(f"<{name}{''.join(parts)}>{join(children)}</{name}>")


def join(children: Iterable[Any]) -> Markup:
    return Markup("".join(esc(c) for c in children))


def code(value: Any) -> Markup:
    return tag("code", value) if value not in (None, "") else Markup("")


def when(value: str | None) -> str:
    return f"{value[:10]} {value[11:16]} UTC" if value else ""


def words(value: Any) -> str:
    return str(value or "").replace("_", " ")


def plural(n: int, word: str, many: str = "") -> str:
    return f"{n} {word}" if n == 1 else f"{n} {many or word + 's'}"


def table(
    label: str, headers: Sequence[str], rows: Iterable[Sequence[Any]], num: Sequence[int] = ()
) -> Markup:
    """The first cell of each row is its header. ``num`` lists right-aligned columns."""

    def cell(i: int, value: Any) -> Markup:
        cls = "num" if i in num else None
        return tag("td", value, cls=cls) if i else tag("th", value, scope="row")

    head = join(
        tag("th", h, scope="col", cls="num" if i in num else None) for i, h in enumerate(headers)
    )
    body = join(tag("tr", *(cell(i, v) for i, v in enumerate(r))) for r in rows)
    return _scroll(label, tag("table", tag("thead", tag("tr", head)), tag("tbody", body)))


def _scroll(label: str, content: Markup) -> Markup:
    return tag("div", content, cls="scroll", tabindex="0", role="region", aria_label=label)


def facts(pairs: Iterable[tuple[str, Any]]) -> Markup:
    return tag("dl", *(join((tag("dt", k), tag("dd", v))) for k, v in pairs if v not in (None, "")))


def prose(label: str, value: Any) -> Markup:
    return join((tag("h4", label), tag("div", value, cls="prose"))) if value else Markup("")


def subject(o: dict[str, Any]) -> Markup:
    if o["subject_type"] == "operation":
        name = f" {o['graphql_operation_name']}" if o["graphql_operation_name"] else ""
        return code(f"{o['method']} {o['origin']}{o['path']}{name}")
    if o["subject_type"] == "entity":
        return code(o["entity"])
    return code(f"{o['origin']} {o['service'] or ''}".strip())


# ------------------------------------------------------------------ charts


def bar(counts: dict[str, int], width: int, height: int) -> Markup:
    """One whole split into states. Hidden from assistive technology: text has the numbers."""
    shown = [(k, counts[k]) for k in DRAWN if counts.get(k)]
    total = sum(n for _, n in shown)
    if not total:
        return Markup("")
    gap, least = 2, 3
    room = width - gap * (len(shown) - 1)
    # Tiny parts stay visible; the larger ones give up the space.
    sizes = [max(least, room * n / total) for _, n in shown]
    spare = sum(sizes) - room
    large = sum(s for s in sizes if s > 4 * least)
    if large:
        sizes = [s - spare * s / large if s > 4 * least else s for s in sizes]
    x = 0.0
    rects = []
    for (k, _), size in zip(shown, sizes, strict=True):
        inset = 1 if k == "unknown" else 0
        rects.append(
            tag(
                "rect",
                x=f"{x + inset:.1f}",
                y=inset,
                width=f"{max(1.0, size - 2 * inset):.1f}",
                height=height - 2 * inset,
                cls=f"f-{k}",
            )
        )
        x += size + gap
    return tag("svg", *rects, viewBox=f"0 0 {width} {height}", aria_hidden="true")


def legend(states: dict[str, Any], counts: dict[str, int]) -> Markup:
    return tag(
        "ul",
        *(
            tag(
                "li",
                tag(
                    "svg",
                    tag("rect", x=1, y=1, width=10, height=10, cls=f"f-{k}"),
                    viewBox="0 0 12 12",
                    aria_hidden="true",
                ),
                tag("strong", counts.get(k, 0)),
                f" {s['label'].lower()}",
            )
            for k, s in states.items()
        ),
        cls="legend",
    )


def _step(top: int) -> int:
    raw = max(1.0, top / 4)
    size = 1
    while True:
        for m in (1, 2, 5):
            if m * size >= raw:
                return m * size
        size *= 10


def trend_chart(points: list[dict[str, Any]]) -> Markup:
    """Step lines over time, named at their ends."""
    w, h, left, right, top, bottom = 960, 220, 44, 120, 14, 28
    times = [parse_text(p["at"]).timestamp() for p in points]
    t0 = times[0]
    t1 = max(times[-1] + (times[-1] - t0) * 0.03, t0 + 1)
    step = _step(max(p["applicable"] for p in points))
    peak = max(1, -(-max(p["applicable"] for p in points) // step)) * step

    def x(t: float) -> float:
        return left + (t - t0) / (t1 - t0) * (w - left - right)

    def y(v: float) -> float:
        return float(h - bottom - v / peak * (h - top - bottom))

    parts: list[Markup] = []
    for v in range(0, peak + 1, step):
        at = f"{y(v):.1f}"
        parts.append(tag("line", cls="grid", x1=left, x2=w - right, y1=at, y2=at))
        parts.append(tag("text", v, x=left - 8, y=f"{y(v) + 4:.1f}", text_anchor="end"))
    parts.append(tag("text", when(points[0]["at"]), x=left, y=h - 8))
    parts.append(tag("text", when(points[-1]["at"]), x=w - right, y=h - 8, text_anchor="end"))
    last = points[-1]
    for k in SERIES:
        d = f"M{left} {y(points[0][k]):.1f}" + "".join(
            f"H{x(t):.1f}V{y(p[k]):.1f}" for t, p in zip(times[1:], points[1:], strict=True)
        )
        parts.append(tag("path", d=f"{d}H{w - right}", cls=f"line {k}"))
    # Labels keep 15 units apart, pushed down first and then back up from the bottom edge.
    ends = sorted(((y(last[k]), k) for k in SERIES), key=lambda e: e[0])
    spots: list[float] = []
    for at_, _ in ends:
        spots.append(max(at_, spots[-1] + 15) if spots else at_)
    floor = float(h - bottom + 4)
    for i in range(len(spots) - 1, -1, -1):
        spots[i] = min(spots[i], floor)
        floor = spots[i] - 15
    for (at_, k), spot in zip(ends, spots, strict=True):
        lead = f"M{w - right + 2} {at_:.1f}L{w - right + 10} {spot:.1f}h8"
        parts.append(tag("path", d=lead, cls=f"line {k}"))
        label = f"{k.capitalize()} {last[k]}"
        parts.append(tag("text", label, x=w - right + 22, y=f"{spot + 4:.1f}", cls="end"))
    now = ", ".join(f"{k} {last[k]}" for k in SERIES)
    return tag(
        "svg",
        *parts,
        viewBox=f"0 0 {w} {h}",
        cls="trend",
        role="img",
        aria_label=f"Obligations over time. At the end: {now}.",
    )


# ------------------------------------------------------------------ sections


def _summary(d: dict[str, Any]) -> Markup:
    confirmed = d["findings"]["confirmed"]
    totals = d["coverage_map"]["totals"]
    applicable = sum(totals[k] for k in APPLICABLE)
    by_sev = [(s, sum(1 for f in confirmed if f["severity"] == s)) for s in SEVERITIES]
    rated = [(s, n) for s, n in by_sev if n]
    unrated = len(confirmed) - sum(n for _, n in rated)
    sevs: list[Any] = []
    for s, n in rated:
        sevs += [", " if sevs else "", tag("span", f"{n} {s}", cls=f"sev {s}")]
    if unrated:
        sevs += [", " if sevs else "", f"{unrated} not rated"]
    lines = [
        tag("li", tag("strong", plural(len(confirmed), "confirmed finding")), ": ", *sevs, ".")
        if confirmed
        else tag("li", tag("strong", "No confirmed findings.")),
    ]
    if not sum(totals.values()):
        lines.append(tag("li", "No plan yet, so there is no coverage to report."))
    else:
        if applicable:
            lines.append(
                tag(
                    "li",
                    tag("strong", f"{totals['reviewed']} of {applicable}"),
                    " applicable checks have a current result that a reviewer accepted.",
                )
            )
        rest = applicable - totals["reviewed"]
        if rest or totals["unknown"]:
            lines.append(
                tag(
                    "li",
                    tag("strong", f"{rest + totals['unknown']}"),
                    " are not settled: ",
                    ", ".join(
                        f"{totals[k]} {d['coverage_map']['states'][k]['label'].lower()}"
                        for k in ("concluded", "stale", "blocked", "open", "unknown")
                        if totals[k]
                    ),
                    ". ",
                    tag("a", "See what was not tested", href="#not-tested"),
                    ".",
                )
            )
    return join((tag("ul", *lines), tag("p", d["statement"], cls="statement")))


def _retest(r: dict[str, Any]) -> Markup | None:
    """The state, then each place that was tested again."""
    done = [p for p in r["places"] if p["retest"]]
    if not done:
        return None
    return join(
        (
            tag("strong", r["label"]),
            *(
                tag(
                    "div",
                    f"{when(p['retest']['performed_at'])}: {words(p['retest']['outcome'])}, ",
                    p["subject_label"],
                )
                for p in done
            ),
        )
    )


def _risk(r: dict[str, Any] | None) -> Markup | None:
    if r is None:
        return None
    until = f"until {r['until']}" if r["active"] else f"until {r['until']}. This day has passed"
    return join((f"By {r['owner']} {until}. ", tag("div", r["reason"], cls="prose")))


def _finding(f: dict[str, Any]) -> Markup:
    c = f["cvss"]
    severity = f["severity"] or "not rated"
    return tag(
        "article",
        tag("h3", f["title"]),
        facts(
            [
                ("Severity", tag("span", severity, cls=f"sev {severity}")),
                ("Reason", f["severity_basis"]),
                (
                    f"CVSS {c['version']}" if c else "CVSS",
                    join((f"{c['score']} ({c['severity']}, {c['label']}) ", code(c["vector"])))
                    if c
                    else None,
                ),
                ("Weakness", f["cwe_id"]),
                ("Retest", _retest(f["retest"])),
                ("Risk accepted", _risk(f["risk"])),
                ("Accepted", f"{when(f['reviewed_at'])} by {f['reviewed_by']}"),
                ("Evidence", _codes(f["evidence"])),
                ("Contradicting evidence", _codes(f["contradicting"])),
                ("Record", code(f["id"])),
            ]
        ),
        prose("Description", f["description"]),
        _proof(f["proof"]) or "",
        prose("Impact", f["impact"]),
        prose("Remediation", f["remediation"]),
        cls=f"finding {severity}",
        id=f["id"],
    )


_QUOTE_CHECK = {
    "matched": "Quote matched: these words are in the stored evidence.",
    "not_found": "Quote not found in the stored evidence.",
    "not_checked": "Quote could not be compared with the stored evidence.",
}


def _proof(uses: list[dict[str, Any]]) -> Markup | None:
    """Named proof and baseline, with the quoted words. Matching text is not a judgment."""
    if not uses:
        return None
    rows = []
    order = {"proof": 0, "baseline": 1}
    for u in sorted(uses, key=lambda u: order.get(u["role"], 2)):
        check = _QUOTE_CHECK.get(u["quote_check"])
        if u["in_baseline"]:
            check = f"{check} The baseline holds them too."
        if not u["accepted"]:
            check = (
                f"{check or ''} This attempt is not accepted, or a later one replaced it.".strip()
            )
        rows.append(
            join(
                (
                    tag(
                        "p",
                        tag("strong", (u["role"] or "evidence").capitalize()),
                        " ",
                        code(u["evidence_id"]),
                    ),
                    tag("blockquote", u["quote"]) if u["quote"] else "",
                    tag("p", check, cls="soft") if check else "",
                )
            )
        )
    return join((tag("h4", "What shows it"), *rows))


def _codes(ids: list[str]) -> Markup:
    return join(join((" ", code(x))) if i else code(x) for i, x in enumerate(ids))


def _findings(d: dict[str, Any]) -> Markup:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    confirmed = sorted(
        d["findings"]["confirmed"],
        key=lambda f: (
            order.get(f["severity"], len(order)),
            -(f["cvss"]["score"] if f["cvss"] else 0),
            f["created_at"],
        ),
    )
    out: list[Any] = []
    if len(confirmed) > 1:
        out.append(
            table(
                "Confirmed findings",
                ("Finding", "Severity", "CVSS", "Weakness"),
                [
                    (
                        tag("a", f["title"], href=f"#{f['id']}"),
                        tag("span", f["severity"] or "not rated", cls=f"sev {f['severity']}"),
                        f"{f['cvss']['score']} (v{f['cvss']['version']})" if f["cvss"] else "",
                        f["cwe_id"],
                    )
                    for f in confirmed
                ],
            )
        )
    out += [_finding(f) for f in confirmed]
    if not confirmed:
        out.append(tag("p", "No confirmed findings. This is not proof that there are none."))
    drafts = d["findings"]["unconfirmed"]
    if drafts:
        out += [
            tag("h3", f"Unconfirmed drafts ({len(drafts)})"),
            tag("p", "Ideas that nobody has confirmed with reviewed evidence. Not findings."),
            tag("ul", *(tag("li", x["title"], " ", code(x["id"])) for x in drafts)),
        ]
    scan = d["scanner_results"]
    if scan["total"]:
        n = scan["by_status"]
        out += [
            tag("h3", "What scanners reported"),
            tag(
                "p",
                f"{', '.join(scan['tools'])}: {plural(scan['total'], 'scanner result')}. These are "
                f"claims by a tool, not findings. Made into a draft: {n['promoted']}. "
                f"Dismissed with a reason: {n['dismissed']}. Not reviewed: {n['new']}.",
            ),
        ]
    return join(out)


def _ratio(counts: dict[str, int], applicable: int) -> str:
    if applicable:
        return f"{counts['reviewed']} of {applicable}"
    return "undecided" if counts["unknown"] else "none apply"


def _coverage(d: dict[str, Any]) -> Markup:
    m = d["coverage_map"]
    if not m["controls"]:
        return tag("p", "No plan yet. Nothing in this record says what should be tested.")
    rows: list[Markup] = []
    pack = None
    for c in m["controls"]:
        name = f"{c['pack_id']} {c['pack_version']}"
        if name != pack:
            pack = name
            rows.append(tag("tr", tag("th", name, colspan=5, scope="colgroup"), cls="group"))
        n = c["counts"]
        of = sum(n[k] for k in APPLICABLE)
        rows.append(
            tag(
                "tr",
                tag("th", tag("div", c["title"]), code(c["control_id"]), scope="row"),
                tag("td", _ratio(n, of), cls="num"),
                tag("td", bar(n, 176, 10), cls="bar-cell"),
                tag("td", c["issues"] or "", cls="num"),
                tag("td", n["unknown"] or "", cls="num"),
            )
        )
    head = tag(
        "tr",
        tag("th", "Check", scope="col"),
        tag("th", "Reviewed", scope="col", cls="num"),
        tag("th", "All states", scope="col"),
        tag("th", "Issues observed", scope="col", cls="num"),
        tag("th", "Undecided", scope="col", cls="num"),
    )
    grid = tag("table", tag("thead", head), tag("tbody", *rows))
    points = d["coverage_trend"]["points"]
    return join(
        (
            tag(
                "p",
                "Every planned check is in exactly one state. This counts planned work only: parts "
                "of the target that no import revealed are not in it.",
            ),
            bar(m["totals"], 960, 24),
            legend(m["states"], m["totals"]),
            tag("h3", "By check"),
            _scroll("Coverage by check", grid),
            tag("h3", "Progress over time") if points else "",
            trend_chart(points) if points else "",
        )
    )


def _residual(d: dict[str, Any]) -> Markup:
    states = d["coverage_map"]["states"]
    out: list[Any] = []
    for key, group in d["residual"].items():
        if not group["total"]:
            continue
        noted = any(o["note"] for o in group["items"])
        # One row per check, context and reason, with every place under it.
        places: dict[tuple[str, str, str], list[Markup]] = {}
        for o in group["items"]:
            note = words(o["note"]) if key == "concluded" else o["note"] or ""
            places.setdefault((o["control_title"], o["context"], note), []).append(subject(o))
        rows = [
            (title, join(tag("div", x) for x in where), context, *((note,) if noted else ()))
            for (title, context, note), where in places.items()
        ]
        label = states[key]["label"]
        out += [
            tag("h3", f"{label} ({group['total']})"),
            tag("p", states[key]["meaning"], cls="soft"),
            table(label, ("Check", "Where", "Context", *(("Reason",) if noted else ())), rows),
        ]
        more = group["total"] - len(group["items"])
        if more:
            out.append(tag("p", f"{more} more are in the CSV and JSON reports."))
    gaps = d["not_tried"]
    if gaps["total"]:
        out += [
            tag("h3", f"Tested, with parts left out ({gaps['total']})"),
            tag(
                "p",
                "These checks have an accepted result. Their tests did not try this:",
                cls="soft",
            ),
            table(
                "Parts left out",
                ("Check", "Where", "Result", "Not tried"),
                [
                    (o["control_title"], subject(o), words(o["outcome"]), o["note"])
                    for o in gaps["items"]
                ],
            ),
        ]
        if gaps["total"] > len(gaps["items"]):
            out.append(
                tag("p", f"{gaps['total'] - len(gaps['items'])} more are in the JSON report.")
            )
    if d["not_applicable"]:
        out += [
            tag("h3", "Decided not to apply"),
            table(
                "Decided not to apply",
                ("Check", "Reason", "Count"),
                [(x["control_title"], x["reason"], x["count"]) for x in d["not_applicable"]],
                num=(2,),
            ),
        ]
    x = d["exclusions"]
    out += [
        tag("h3", "Left out of the plan"),
        tag(
            "ul",
            tag("li", "Excluded by scope: ", _codes(x["scope_excludes"]) or "nothing", "."),
            tag(
                "li",
                f"{plural(x['quarantined_entries'], 'imported entry', 'imported entries')}"
                " set aside as out of scope or unreadable.",
            ),
            tag(
                "li",
                f"{plural(x['operations_needing_scope_review'], 'operation')} waiting for a scope "
                "decision.",
            ),
        ),
    ]
    return join(out)


def _retests(d: dict[str, Any]) -> Markup:
    if not d["retests"]:
        return tag("p", "No retests are recorded.")

    def side(label: str, a: dict[str, Any] | None) -> Markup:
        if a is None:
            return tag("div", tag("h4", label), tag("p", "No earlier result is recorded."))
        return tag(
            "div",
            tag("h4", f"{label}: {words(a['outcome'])}"),
            tag("p", when(a["performed_at"]), cls="soft"),
            tag("div", a["summary"], cls="prose"),
        )

    return join(
        join(
            (
                tag("h3", r["obligation"]["control_title"]),
                tag("p", subject(r["obligation"])),
                tag("div", side("Before", r["before"]), side("Retest", r["after"]), cls="pair"),
            )
        )
        for r in d["retests"]
    )


def _timeline(d: dict[str, Any]) -> Markup:
    events: list[tuple[str, str, Any]] = [
        (v["approved_at"], "Scope approved", f"Version {v['version_no']}")
        for v in d["scope_history"]
        if v["approved_at"]
    ]
    events += [
        (b["created_at"], "Import", join((code(b["source_name"]), f" ({b['adapter']})")))
        for b in d["sources"]
    ]
    events += [
        (f["reviewed_at"], "Finding confirmed", f["title"]) for f in d["findings"]["confirmed"]
    ]
    events += [
        (
            r["after"]["performed_at"],
            "Retest",
            f"{r['obligation']['control_title']}: {words(r['after']['outcome'])}",
        )
        for r in d["retests"]
    ]
    events.sort(key=lambda e: e[0])
    if not events:
        return tag("p", "Nothing has happened yet.")
    hidden = max(0, len(events) - MAX_EVENTS)
    return join(
        (
            tag("p", f"{hidden} earlier events are not shown.") if hidden else "",
            table(
                "Timeline",
                ("When", "What", "Detail"),
                [(tag("span", when(a), cls="when"), b, c) for a, b, c in events[hidden:]],
            ),
        )
    )


def _scope(d: dict[str, Any]) -> Markup:
    e, s = d["engagement"], d["scope"]
    about = facts(
        [
            ("Objective", e["objective"]),
            ("Owner", e["owner"]),
            ("Authorization", e["authorization_ref"]),
            ("Dates", f"{e['starts_on'] or 'not stated'} to {e['ends_on'] or 'not stated'}"),
            ("Status", e["status"]),
        ]
    )
    if s is None:
        return join(
            (about, tag("p", "No approved scope. Nothing in this record is authorized work."))
        )
    return join(
        (
            about,
            tag(
                "p",
                f"Scope version {s['version_no']}, approved {when(s['approved_at'])} by "
                f"{s['approved_by']}. Source: ",
                code(s["source_ref"]) or "not stated",
                "." + (f" Expires {when(s['expires_at'])}." if s["expires_at"] else ""),
            ),
            table(
                "Scope rules",
                ("Rule", "Kind", "Value", "Ports"),
                [
                    (r["effect"], words(r["kind"]), code(r["value"]), r["ports"] or "any")
                    for r in s["rules"]
                ],
            ),
            facts(
                [
                    ("Permitted", ", ".join(s["permitted_activities"]) or "not stated"),
                    ("Prohibited", ", ".join(s["prohibited_activities"]) or "not stated"),
                ]
            ),
            prose("Constraints", s["constraints"]),
        )
    )


def _sources(d: dict[str, Any]) -> Markup:
    if not d["sources"]:
        return tag("p", "No imports.")
    return join(
        (
            tag("p", "Evidence is stored redacted. Raw requests and responses are not kept."),
            table(
                "Evidence sources",
                ("File", "Format", "Imported", "Entries", "Accepted", "Set aside", "SHA-256"),
                [
                    (
                        code(b["source_name"]),
                        b["adapter"],
                        tag("span", when(b["created_at"]), cls="when"),
                        b["entries"],
                        b["accepted"],
                        b["quarantined"] + b["rejected"],
                        code(b["source_sha256"]),
                    )
                    for b in d["sources"]
                ],
                num=(3, 4, 5),
            ),
        )
    )


def _reading(d: dict[str, Any]) -> Markup:
    return join(
        (
            facts((words(k).capitalize(), v) for k, v in d["definitions"].items()),
            tag("h3", "Limits of this report"),
            tag("ul", *(tag("li", x) for x in d["limitations"])),
        )
    )


SECTIONS = (
    ("summary", "Summary", _summary),
    ("findings", "Findings", _findings),
    ("coverage", "Coverage", _coverage),
    ("not-tested", "Not tested or not settled", _residual),
    ("retests", "Retests", _retests),
    ("timeline", "Timeline", _timeline),
    ("scope", "Scope and authorization", _scope),
    ("sources", "Evidence sources", _sources),
    ("reading", "How to read this", _reading),
)


def render_html(d: dict[str, Any]) -> str:
    css = files("rtic.reporting").joinpath("report.css").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    e = d["engagement"]
    head = (
        '<meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{esc(policy)}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>Assessment report: {esc(e['name'])}</title><style>{css}</style>"
    )
    body = join(
        (
            tag(
                "header",
                tag("p", "Security assessment report", cls="soft"),
                tag("h1", e["name"]),
                tag(
                    "p",
                    f"Generated {when(d['generated_at'])} by {d['generated_by']} with RTIC "
                    f"{d['rtic_version']}. Record ",
                    code(e["id"]),
                    ".",
                    cls="soft",
                ),
            ),
            tag(
                "nav",
                tag("ul", *(tag("li", tag("a", t, href=f"#{i}")) for i, t, _ in SECTIONS)),
                aria_label="Contents",
            ),
            tag(
                "main",
                *(tag("section", tag("h2", t), render(d), id=i) for i, t, render in SECTIONS),
            ),
        )
    )
    return f'<!DOCTYPE html>\n<html lang="en"><head>{head}</head><body>{body}</body></html>\n'
