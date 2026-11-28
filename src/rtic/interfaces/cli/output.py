"""CLI rendering: JSON for machines, compact aligned text for humans."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable, Sequence
from typing import Any

from pydantic import BaseModel

from rtic.domain.models import Engagement, Program, ScopeDecision, ScopeRule, ScopeVersion


def to_jsonable(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: to_jsonable(v) for k, v in value.items()}
    return value


def emit_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(to_jsonable(payload), indent=2, sort_keys=False) + "\n")


def _safe(text: object) -> str:
    """Strip terminal control characters from anything printed (imported data is untrusted)."""
    s = str(text)
    return "".join(
        ch if ch.isprintable() or ch in "\t" else "\N{REPLACEMENT CHARACTER}" for ch in s
    )


def _safe_block(text: str) -> str:
    """Like _safe, but keeps newlines (for multi-line JSON views)."""
    return "\n".join(_safe(line) for line in text.split("\n"))


def table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    data = [[_safe(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in data:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))
    line = "  ".join(h.upper().ljust(widths[i]) for i, h in enumerate(headers))
    out = [line.rstrip()]
    for r in data:
        out.append("  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip())
    if not data:
        out.append("(none)")
    return "\n".join(out)


def kv(pairs: Sequence[tuple[str, object]]) -> str:
    width = max((len(k) for k, _ in pairs), default=0)
    return "\n".join(
        f"{k.ljust(width)}  {_safe(v if v not in (None, '') else '-')}" for k, v in pairs
    )


def render_program(p: Program) -> str:
    return kv(
        [("id", p.id), ("name", p.name), ("description", p.description), ("created", p.created_at)]
    )


def render_engagements(items: list[Engagement]) -> str:
    return table(
        ["id", "name", "status", "owner", "ends"],
        [[e.id, e.name, e.status.value, e.owner, e.ends_on or "-"] for e in items],
    )


def render_engagement(e: Engagement) -> str:
    return kv(
        [
            ("id", e.id),
            ("program", e.program_id),
            ("name", e.name),
            ("status", e.status.value),
            ("objective", e.objective),
            ("owner", e.owner),
            ("authorization", e.authorization_ref),
            ("starts", e.starts_on),
            ("ends", e.ends_on),
            ("approvers", ", ".join(e.approvers)),
            ("row_version", e.row_version),
            ("updated", e.updated_at),
        ]
    )


def _rule_constraints(r: ScopeRule) -> str:
    parts = []
    if r.ports is not None:
        parts.append("ports=" + ",".join(str(p) for p in r.ports))
    if r.schemes is not None:
        parts.append("schemes=" + ",".join(r.schemes))
    return " ".join(parts) or "-"


def render_scope(sv: ScopeVersion) -> str:
    head = kv(
        [
            ("scope version", f"{sv.version_no} ({sv.id})"),
            ("status", sv.status.value),
            ("row_version", sv.row_version),
            ("source_ref", sv.source_ref),
            (
                "effective",
                f"{sv.effective_from or 'immediately'} -> {sv.expires_at or 'no expiry set'}",
            ),
            ("permitted", ", ".join(sv.permitted_activities)),
            ("prohibited", ", ".join(sv.prohibited_activities)),
            ("constraints", sv.constraints_text),
            ("retention", sv.retention_text),
            ("approved", f"{sv.approved_at} by {sv.approved_by}" if sv.approved_at else None),
            ("based_on", sv.based_on_id),
        ]
    )
    rules = table(
        ["rule id", "effect", "kind", "value", "constraints", "note"],
        [
            [r.id, r.effect.value, r.kind.value, r.value_norm, _rule_constraints(r), r.note]
            for r in sv.rules
        ],
    )
    warn = ""
    if sv.status.value != "approved":
        warn = "\nNOTE: this version is not approved and authorizes nothing."
    return f"{head}\n\n{rules}{warn}"


def render_versions(items: list[ScopeVersion]) -> str:
    return table(
        ["no", "id", "status", "rules", "approved", "source_ref"],
        [
            [
                s.version_no,
                s.id,
                s.status.value,
                len(s.rules),
                s.approved_at or "-",
                s.source_ref or "-",
            ]
            for s in items
        ],
    )


def render_decision(d: ScopeDecision) -> str:
    head = d.decision.value.upper()
    lines = [
        f"{head}  {_safe(d.target)}",
        kv(
            [
                ("normalized", json.dumps(d.normalized_target) if d.normalized_target else "-"),
                (
                    "scope",
                    f"v{d.scope_version_no} ({d.scope_status.value})"
                    if d.scope_version_no and d.scope_status
                    else "none approved",
                ),
                ("matched rules", ", ".join(d.matched_rule_ids)),
                ("authorizes", "yes" if d.authorizes_new_work else "no"),
                ("evaluated", f"{d.evaluated_at} [{d.policy_engine_version}]"),
            ]
        ),
        "reasons:",
        *[f"  - {_safe(r)}" for r in d.reasons],
        "note: RTIC classifies proposed work; it cannot restrict external tools you run.",
    ]
    return "\n".join(lines)
