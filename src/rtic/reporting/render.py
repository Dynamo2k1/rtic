"""Safe report rendering (spec §13). Pure functions: no database or file access.

- **CSV:** RFC 4180 quoting of every cell, plus spreadsheet formula-injection neutralization. A text
  cell whose first non-blank character is ``= + - @``, a tab, CR or LF gets a leading apostrophe, so
  spreadsheet applications show it as text instead of evaluating it. Numbers are written as numbers.
- **Markdown:** imported values (paths, URLs, parameter names, reasons) go into code spans, where no
  link, image or HTML is interpreted. Free text is HTML-escaped and Markdown-escaped, so it cannot
  create links, images, raw HTML, headings or table breaks.
"""

from __future__ import annotations

import csv
import html
import io
import re
from collections.abc import Iterable, Sequence
from typing import Any

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n")
# Escaping '[' and ']' prevents links and images; '<' is HTML-escaped, which prevents raw HTML and
# autolinks. Block markers matter only at the start of a line.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")
_LEADING_BLOCK = re.compile(r"^(\s*)([#+=-])")
_LEADING_ORDERED = re.compile(r"^(\s*\d+)([.)])")


def csv_cell(value: Any) -> Any:
    """Neutralize one cell. Non-string scalars pass through, so numbers stay numeric."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    stripped = text.lstrip(" \u00a0")
    if stripped.startswith(_FORMULA_START) or text.startswith(_FORMULA_START):
        return "'" + text
    return text


def to_csv(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_NONNUMERIC, lineterminator="\r\n")
    w.writerow([csv_cell(h) for h in headers])
    for row in rows:
        w.writerow([csv_cell(v) for v in row])
    return buf.getvalue()


def md_text(value: Any) -> str:
    """Escape free text for Markdown, keeping line breaks as hard breaks."""
    if value is None:
        return ""
    lines = []
    for raw in str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = html.escape(raw, quote=False)
        line = _MD_SPECIAL.sub(r"\\\1", line)
        line = _LEADING_BLOCK.sub(r"\1\\\2", line)
        line = _LEADING_ORDERED.sub(r"\1\\\2", line)
        lines.append(line)
    return "  \n".join(lines)


def md_cell(value: Any) -> str:
    """Escaped single-line text for a table cell (no block syntax exists inside a cell)."""
    text = " ".join(str(value if value is not None else "").split())
    return _MD_SPECIAL.sub(r"\\\1", html.escape(text, quote=False))


def md_code(value: Any) -> str:
    """Inline code span that safely holds any text (backtick runs are fenced around)."""
    text = " ".join(str(value if value is not None else "").split())
    if not text:
        return ""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    # GFM splits table cells on '|' even inside code spans unless it is backslash-escaped.
    return f"{fence}{pad}{text.replace('|', chr(92) + '|')}{pad}{fence}"


def md_table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Rows must already be escaped with md_cell or md_code."""
    out = ["| " + " | ".join(md_cell(h) for h in headers) + " |"]
    out.append("|" + "|".join("---" for _ in headers) + "|")
    out.extend("| " + " | ".join(r) + " |" for r in rows)
    return "\n".join(out)


def _pct(ratio: dict[str, Any]) -> str:
    return f"{ratio['display']} ({ratio['numerator']} / {ratio['denominator']})"


def render_markdown(d: dict[str, Any]) -> str:
    """Render report data from ``application.reports.report_data``."""
    e = d["engagement"]
    cov = d["coverage"]
    lines: list[str] = [
        f"# Assessment record: {md_text(e['name'])}",
        "",
        f"Generated {md_code(d['generated_at'])} by {md_code(d['generated_by'])} with rtic "
        f"{md_code(d['rtic_version'])}. Engagement {md_code(e['id'])}.",
        "",
        "> " + md_text(d["statement"]),
        "",
        "## Engagement",
        md_table(
            ["Field", "Value"],
            [
                [md_cell(k), md_cell(v)]
                for k, v in (
                    ("Objective", e["objective"]),
                    ("Owner", e["owner"]),
                    ("Authorization reference", e["authorization_ref"]),
                    ("Status", e["status"]),
                    ("Dates", f"{e['starts_on'] or '?'} to {e['ends_on'] or '?'}"),
                )
            ],
        ),
        "",
        "## Scope",
    ]
    s = d["scope"]
    if s is None:
        lines.append("No approved scope. Nothing in this record is authorized work.")
    else:
        lines += [
            f"Approved version {s['version_no']} ({md_code(s['id'])}),"
            f" approved {md_code(s['approved_at'])}"
            f" by {md_code(s['approved_by'])}. Source document: {md_code(s['source_ref'])}."
            + (f" Expires {md_code(s['expires_at'])}." if s["expires_at"] else ""),
            "",
            md_table(
                ["Effect", "Kind", "Value", "Ports"],
                [
                    [
                        md_cell(r["effect"]),
                        md_cell(r["kind"]),
                        md_code(r["value"]),
                        md_cell(r["ports"] or "any"),
                    ]
                    for r in s["rules"]
                ],
            ),
            "",
            "Permitted activities: "
            + md_cell(", ".join(s["permitted_activities"]) or "not stated")
            + ".  ",
            "Prohibited activities: "
            + md_cell(", ".join(s["prohibited_activities"]) or "not stated")
            + ".",
        ]
        if s["constraints"]:
            lines += ["", "Constraints:  ", md_text(s["constraints"])]
    lines += [
        "",
        "Scope history: "
        + ", ".join(f"v{v['version_no']} {md_cell(v['status'])}" for v in d["scope_history"]),
        "",
        "## Evidence sources",
        md_table(
            [
                "Import",
                "Source file",
                "Adapter",
                "SHA-256",
                "Imported",
                "Entries",
                "Accepted",
                "Quarantined",
                "Rejected",
            ],
            [
                [
                    md_code(b["id"]),
                    md_code(b["source_name"]),
                    md_cell(b["adapter"]),
                    md_code(b["source_sha256"][:16] + "…"),
                    md_code(b["created_at"]),
                    md_cell(b["entries"]),
                    md_cell(b["accepted"]),
                    md_cell(b["quarantined"]),
                    md_cell(b["rejected"]),
                ]
                for b in d["sources"]
            ],
        )
        if d["sources"]
        else "No imports.",
        "",
        "All evidence is stored redacted. Raw request and response content is not retained.",
        "",
        "## Exclusions",
        f"- Explicit scope exclusions: {len(d['exclusions']['scope_excludes'])}"
        + (
            " (" + ", ".join(md_code(x) for x in d["exclusions"]["scope_excludes"]) + ")"
            if d["exclusions"]["scope_excludes"]
            else ""
        ),
        "- Out-of-scope or unparseable source entries quarantined: "
        f"{d['exclusions']['quarantined_entries']}",
        "- Operations awaiting scope review (not planned): "
        f"{d['exclusions']['operations_needing_scope_review']}",
        f"- Obligations decided not applicable: {cov['counts']['not_applicable']}",
        "",
        "## Coverage",
        f"Packs: {', '.join(md_code(p) for p in cov['packs']) or 'none'}. Scope version: "
        f"{cov['scope_version_no'] if cov['scope_version_no'] is not None else 'none'}.",
        "",
        md_table(
            ["Measure", "Value"],
            [
                [md_cell("Identified obligations"), md_cell(cov["identified_obligations"])],
                [md_cell("Applicable (denominator)"), md_cell(cov["applicable"])],
                [md_cell("Execution completion"), md_cell(_pct(cov["execution_completion"]))],
                [
                    md_cell("Evidence-reviewed coverage"),
                    md_cell(_pct(cov["evidence_reviewed_coverage"])),
                ],
                [md_cell("Discovery completeness"), md_cell(cov["discovery_completeness"])],
            ],
        ),
        "",
        "### Outcome breakdown",
        "These categories are kept apart on purpose. *No issue observed* is not *not assessed*,"
        " and neither means secure.",
        "",
        md_table(
            ["Category", "Count"],
            [[md_cell(k), md_cell(v)] for k, v in d["outcome_breakdown"].items()],
        ),
        "",
        "## Findings",
    ]
    confirmed = d["findings"]["confirmed"]
    if not confirmed:
        lines.append("No confirmed findings.")
    for f in confirmed:
        lines += [
            "",
            f"### {md_text(f['title'])}",
            md_table(
                ["Field", "Value"],
                [
                    [md_cell("ID"), md_code(f["id"])],
                    [md_cell("Severity"), md_cell(f["severity"] or "not rated")],
                    [md_cell("Severity basis"), md_cell(f["severity_basis"] or _basis(f))],
                    *(
                        [
                            [
                                md_cell(f"CVSS {c['version']}"),
                                md_cell(f"{c['score']} ({c['severity']}, {c['label']}) ")
                                + md_code(c["vector"]),
                            ]
                        ]
                        if (c := f["cvss"])
                        else []
                    ),
                    [md_cell("Weakness"), md_cell(f["cwe_id"] or "not stated")],
                    [md_cell("Reviewed"), md_cell(f"{f['reviewed_at']} by {f['reviewed_by']}")],
                    [md_cell("Retest"), md_cell(f["retest"]["label"])],
                    *(
                        [
                            [
                                md_cell("Risk accepted"),
                                md_cell(
                                    f"by {r['owner']} until {r['until']}"
                                    + ("" if r["active"] else " (this day has passed)")
                                    + f": {r['reason']}"
                                ),
                            ]
                        ]
                        if (r := f["risk"])
                        else []
                    ),
                    [
                        md_cell("Supporting evidence"),
                        ", ".join(md_code(x) for x in f["evidence"]) or md_cell("none"),
                    ],
                    [
                        md_cell("Contradicting evidence"),
                        ", ".join(md_code(x) for x in f["contradicting"]) or md_cell("none"),
                    ],
                    [
                        md_cell("Derived from attempts"),
                        ", ".join(md_code(x) for x in f["attempts"]) or md_cell("none"),
                    ],
                ],
            ),
        ]
        for label, key in (
            ("Description", "description"),
            ("Impact", "impact"),
            ("Remediation", "remediation"),
        ):
            if f[key]:
                lines += ["", f"**{label}**  ", md_text(f[key])]
        if f["proof"]:
            lines += [
                "",
                md_table(
                    ["Evidence", "Role", "Quoted words", "Check"],
                    [
                        [
                            md_code(u["evidence_id"]),
                            md_cell(u["role"] or "not stated"),
                            md_code(u["quote"]) if u["quote"] else "",
                            md_cell(
                                _QUOTE_CHECK.get(u["quote_check"], "")
                                + ("" if u["accepted"] else " (attempt not accepted or replaced)")
                            ),
                        ]
                        for u in f["proof"]
                    ],
                ),
            ]
    scan = d["scanner_results"]
    if scan["total"]:
        n = scan["by_status"]
        rated = ", ".join(f"{v} {k}" for k, v in scan["new_by_severity"].items() if v)
        lines += [
            "",
            "### Scanner results",
            f"{md_text(', '.join(scan['tools']))} reported {scan['total']} result(s). They are not "
            f"findings: {n['promoted']} were turned into finding drafts, "
            f"{n['dismissed']} were dismissed with a reason, and {n['new']} were not reviewed"
            + (f" ({rated})." if rated else "."),
        ]
    drafts = d["findings"]["unconfirmed"]
    lines += [
        "",
        f"Unconfirmed draft findings (not findings until a human confirms them): {len(drafts)}. "
        f"Rejected: {d['findings']['rejected']}.",
    ]
    if drafts:
        lines += [
            "",
            md_table(
                ["ID", "Title", "Source"],
                [[md_code(x["id"]), md_cell(x["title"]), md_cell(x["source"])] for x in drafts],
            ),
        ]
    lines += ["", "## Attention"]
    att = d["attention"]
    for title, key in (
        ("Issues observed", "issue_observed"),
        ("Inconclusive", "inconclusive"),
        ("Blocked", "blocked"),
        ("Stale or needing retest", "stale"),
    ):
        items = att[key]["items"]
        lines += ["", f"### {title} ({att[key]['total']})"]
        if not items:
            lines.append("None.")
            continue
        lines.append(
            md_table(
                ["Obligation", "Control", "Subject", "Context", "Review", "Note"],
                [
                    [
                        md_code(o["id"]),
                        md_code(o["control_id"]),
                        md_code(_subject_text(o)),
                        md_cell(o["context"]),
                        md_cell(o["review"]),
                        md_code(o["note"]) if o["note"] else "",
                    ]
                    for o in items
                ],
            )
        )
        if att[key]["truncated"]:
            lines.append(f"\n(first {len(items)} shown; the CSV export lists all)")
    gaps = d["not_tried"]
    if gaps["total"]:
        lines += [
            "",
            f"### Tested, with parts left out ({gaps['total']})",
            md_table(
                ["Obligation", "Control", "Subject", "Outcome", "Not tried"],
                [
                    [
                        md_code(o["id"]),
                        md_code(o["control_id"]),
                        md_code(_subject_text(o)),
                        md_cell(o["outcome"]),
                        md_cell(o["note"]),
                    ]
                    for o in gaps["items"]
                ],
            ),
        ]
    lines += [
        "",
        "## Definitions",
        md_table(
            ["Term", "Definition"], [[md_cell(k), md_cell(v)] for k, v in d["definitions"].items()]
        ),
        "",
        "## Limitations",
    ]
    lines += [f"- {md_text(x)}" for x in d["limitations"]]
    lines.append("")
    return "\n".join(lines)


_QUOTE_CHECK = {
    "matched": "Quote matched",
    "not_found": "Quote not found",
    "not_checked": "Quote could not be compared",
}


def _basis(f: dict[str, Any]) -> str:
    return "CVSS rating" if f["cvss"] else "not stated"


def _subject_text(o: dict[str, Any]) -> str:
    kind = o.get("subject_type", "operation")
    if kind == "operation":
        return f"{o['method']} {o['path']}"
    if kind == "entity":
        return str(o.get("entity") or o.get("origin") or "")
    return f"{o['origin']} {o.get('service') or ''}".strip()
