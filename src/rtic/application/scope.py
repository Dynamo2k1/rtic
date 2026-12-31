"""Versioned scope: draft, edit rules, approve (humans only), classify targets."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from rtic.application import history
from rtic.application.context import ServiceContext
from rtic.authorization import scope_policy
from rtic.authorization.targets import parse_ports, parse_rule, parse_schemes
from rtic.domain.clock import now_text, parse_text, parse_user_datetime, to_text, utcnow
from rtic.domain.enums import Permission, RuleEffect, RuleKind, ScopeStatus
from rtic.domain.ids import new_id
from rtic.domain.models import ScopeDecision, ScopeRule, ScopeVersion
from rtic.errors import Conflict, InvalidTransition, NotFound, ValidationFailed
from rtic.storage import repositories as repo

MAX_RULES_PER_VERSION = 5000
_ACTIVITY_MAX = 200


def _clean_activities(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        norm = " ".join(v.strip().lower().split())
        if not norm:
            continue
        if len(norm) > _ACTIVITY_MAX:
            raise ValueError("activity labels are limited to 200 characters")
        if norm not in out:
            out.append(norm)
    return out


def _ts(v: str | None) -> str | None:
    if v is None or v == "":
        return None
    try:
        return to_text(parse_user_datetime(v))
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {v!r}: {exc}") from exc


class DraftFields(BaseModel):
    """Editable fields of a draft scope version. ``None`` means 'leave unchanged'."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source_ref: str | None = Field(default=None, max_length=2000)
    source_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    notes: str | None = Field(default=None, max_length=20_000)
    effective_from: str | None = None
    expires_at: str | None = None
    permitted_activities: list[str] | None = None
    prohibited_activities: list[str] | None = None
    constraints_text: str | None = Field(default=None, max_length=20_000)
    retention_text: str | None = Field(default=None, max_length=20_000)

    @field_validator("effective_from", "expires_at")
    @classmethod
    def _norm_ts(cls, v: str | None) -> str | None:
        return _ts(v)

    @field_validator("permitted_activities", "prohibited_activities")
    @classmethod
    def _acts(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _clean_activities(v)


class AddRule(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    effect: RuleEffect
    value: str = Field(min_length=1, max_length=2048)
    kind: RuleKind | None = None
    ports: str | None = None
    schemes: str | None = None
    note: str = Field(default="", max_length=2000)


# ------------------------------------------------------------------ queries


def get_version(ctx: ServiceContext, engagement_id: str, ref: str | int) -> ScopeVersion:
    """Look up by id, by number, or by the aliases 'active' / 'draft'."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="scope.get", subject_type="scope_version", engagement_id=eng.id
    )
    sv: ScopeVersion | None
    if ref == "active":
        sv = repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.APPROVED)
    elif ref == "draft":
        sv = repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.DRAFT)
    elif isinstance(ref, int) or (isinstance(ref, str) and ref.isdigit()):
        sv = repo.get_scope_by_number(ctx.conn, eng.id, int(ref))
    else:
        sv = repo.get_scope_version(ctx.conn, eng.id, ref)
    if sv is None:
        raise NotFound(f"scope version '{ref}' not found for this engagement")
    return sv


def list_versions(ctx: ServiceContext, engagement_id: str) -> list[ScopeVersion]:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW, action="scope.list", subject_type="scope_version", engagement_id=eng.id
    )
    return repo.list_scope_versions(ctx.conn, eng.id)


def _draft(ctx: ServiceContext, engagement_id: str) -> ScopeVersion:
    sv = repo.get_scope_by_status(ctx.conn, engagement_id, ScopeStatus.DRAFT)
    if sv is None:
        raise NotFound("no draft scope version; create one with 'scope draft'")
    return sv


# ------------------------------------------------------------------ commands


_FREE_TEXT = ("source_ref", "notes", "constraints_text", "retention_text")


def _scrubbed(ctx: ServiceContext, fields: DraftFields) -> DraftFields:
    # Activities are compared exactly when scope is checked, so they are refused, never rewritten:
    # a changed prohibition would no longer deny.
    for activity in (*(fields.permitted_activities or ()), *(fields.prohibited_activities or ())):
        if ctx.scrub(activity) != activity:
            raise ValidationFailed(
                "an activity looks like it holds a secret; use a short name for the activity"
                " (not repeated here)"
            )
    text = {k: ctx.scrub(v) for k in _FREE_TEXT if (v := getattr(fields, k))}
    return fields.model_copy(update=text)


def create_draft(
    ctx: ServiceContext,
    engagement_id: str,
    fields: DraftFields | None = None,
    *,
    copy_active: bool = True,
) -> ScopeVersion:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP, action="scope.draft", subject_type="scope_version", engagement_id=eng.id
    )
    if repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.DRAFT) is not None:
        raise Conflict("a draft scope version already exists for this engagement")
    base = repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.APPROVED) if copy_active else None
    f = _scrubbed(ctx, fields or DraftFields())
    sid = new_id("scv")
    now = now_text()

    def pick(name: str, default: object) -> object:
        val = getattr(f, name)
        return default if val is None else val

    try:
        with ctx.write() as conn:
            number = repo.next_scope_number(conn, eng.id)
            conn.execute(
                "INSERT INTO scope_version(id, engagement_id, version_no, status, based_on_id,"
                " source_ref, source_sha256, notes, effective_from, expires_at,"
                " permitted_activities, prohibited_activities, constraints_text, retention_text,"
                " created_at, created_by)"
                " VALUES (?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    sid,
                    eng.id,
                    number,
                    base.id if base else None,
                    pick("source_ref", base.source_ref if base else ""),
                    pick("source_sha256", base.source_sha256 if base else None),
                    pick("notes", ""),
                    pick("effective_from", base.effective_from if base else None),
                    pick("expires_at", base.expires_at if base else None),
                    json.dumps(
                        pick(
                            "permitted_activities", list(base.permitted_activities) if base else []
                        )
                    ),
                    json.dumps(
                        pick(
                            "prohibited_activities",
                            list(base.prohibited_activities) if base else [],
                        )
                    ),
                    pick("constraints_text", base.constraints_text if base else ""),
                    pick("retention_text", base.retention_text if base else ""),
                    now,
                    ctx.actor.id,
                ),
            )
            copied = 0
            if base:
                for rule in base.rules:
                    _insert_rule(
                        conn,
                        eng.id,
                        sid,
                        rule.effect,
                        rule.kind,
                        rule.value_raw,
                        rule.value_norm,
                        rule.ports,
                        rule.schemes,
                        rule.note,
                        rule.position,
                        ctx.actor.id,
                    )
                    copied += 1
            ctx.audit(
                action="scope.draft",
                subject_type="scope_version",
                subject_id=sid,
                engagement_id=eng.id,
                detail={
                    "version_no": number,
                    "based_on": base.id if base else None,
                    "copied_rules": copied,
                },
            )
    except sqlite3.IntegrityError as exc:
        raise Conflict("could not create draft (concurrent modification?)") from exc
    return repo.get_scope_version(ctx.conn, eng.id, sid)  # type: ignore[return-value]


def update_draft(
    ctx: ServiceContext, engagement_id: str, fields: DraftFields, expected_row_version: int
) -> ScopeVersion:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP,
        action="scope.update_draft",
        subject_type="scope_version",
        engagement_id=eng.id,
    )
    draft = _draft(ctx, eng.id)
    changes = _scrubbed(ctx, fields).model_dump(exclude_none=True)
    if not changes:
        return draft
    cols: list[str] = []
    vals: list[object] = []
    for key, val in changes.items():
        cols.append(f"{key} = ?")
        vals.append(json.dumps(val) if isinstance(val, list) else val)
    with ctx.write() as conn:
        cur = conn.execute(
            f"UPDATE scope_version SET {', '.join(cols)}, row_version = row_version + 1"  # noqa: S608
            " WHERE id = ? AND engagement_id = ? AND status = 'draft' AND row_version = ?",
            (*vals, draft.id, eng.id, expected_row_version),
        )
        if cur.rowcount != 1:
            raise Conflict(
                "draft was modified concurrently; reload and retry",
                expected_row_version=expected_row_version,
                current_row_version=draft.row_version,
            )
        ctx.audit(
            action="scope.update_draft",
            subject_type="scope_version",
            subject_id=draft.id,
            engagement_id=eng.id,
            detail={"fields": sorted(changes)},
        )
    return repo.get_scope_version(ctx.conn, eng.id, draft.id)  # type: ignore[return-value]


def _rule_key(
    effect: RuleEffect, kind: RuleKind, norm: str, ports: str | None, schemes: str | None
) -> str:
    return json.dumps([effect.value, kind.value, norm, ports, schemes], separators=(",", ":"))


def _insert_rule(
    conn: sqlite3.Connection,
    engagement_id: str,
    version_id: str,
    effect: RuleEffect,
    kind: RuleKind,
    raw: str,
    norm: str,
    ports: tuple[object, ...] | None,
    schemes: tuple[str, ...] | None,
    note: str,
    position: int,
    actor_id: str,
) -> str:
    rid = new_id("scr")
    ports_json = (
        json.dumps([[p.start, p.end] for p in ports])  # type: ignore[attr-defined]
        if ports is not None
        else None
    )
    schemes_json = json.dumps(list(schemes)) if schemes is not None else None
    conn.execute(
        "INSERT INTO scope_rule(id, engagement_id, scope_version_id, effect, kind, value_raw,"
        " value_norm, ports, schemes, rule_key, note, position, created_at, created_by)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            rid,
            engagement_id,
            version_id,
            effect.value,
            kind.value,
            raw,
            norm,
            ports_json,
            schemes_json,
            _rule_key(effect, kind, norm, ports_json, schemes_json),
            note,
            position,
            now_text(),
            actor_id,
        ),
    )
    return rid


def add_rule(ctx: ServiceContext, engagement_id: str, cmd: AddRule) -> ScopeRule:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP, action="scope.add_rule", subject_type="scope_rule", engagement_id=eng.id
    )
    draft = _draft(ctx, eng.id)
    if len(draft.rules) >= MAX_RULES_PER_VERSION:
        raise ValidationFailed(f"a scope version may hold at most {MAX_RULES_PER_VERSION} rules")
    nr = parse_rule(cmd.value, cmd.kind)
    ports = parse_ports(cmd.ports) if cmd.ports else None
    schemes = parse_schemes(cmd.schemes) if cmd.schemes else None
    if nr.kind is RuleKind.URL_PREFIX and (ports or schemes):
        raise ValidationFailed("URL prefix rules carry their own scheme and port")
    if nr.kind is RuleKind.ASSET_ID and (ports or schemes):
        raise ValidationFailed("asset id rules cannot have port or scheme constraints")
    position = max((r.position for r in draft.rules), default=0) + 1
    try:
        with ctx.write() as conn:
            rid = _insert_rule(
                conn,
                eng.id,
                draft.id,
                cmd.effect,
                nr.kind,
                cmd.value,
                nr.value_norm,
                ports,
                schemes,
                ctx.scrub(cmd.note),
                position,
                ctx.actor.id,
            )
            conn.execute(
                "UPDATE scope_version SET row_version = row_version + 1 WHERE id = ?", (draft.id,)
            )
            ctx.audit(
                action="scope.add_rule",
                subject_type="scope_rule",
                subject_id=rid,
                engagement_id=eng.id,
                detail={
                    "scope_version_id": draft.id,
                    "effect": cmd.effect.value,
                    "kind": nr.kind.value,
                    "value_norm": nr.value_norm,
                    "ports": [str(p) for p in ports] if ports else None,
                    "schemes": list(schemes) if schemes else None,
                },
            )
    except sqlite3.IntegrityError as exc:
        raise Conflict(
            "an identical rule already exists in this draft", value_norm=nr.value_norm
        ) from exc
    for r in repo.list_rules(ctx.conn, draft.id):
        if r.id == rid:
            return r
    raise NotFound("rule vanished after insert")  # pragma: no cover


def draft_rules(
    ctx: ServiceContext, engagement_id: str, fields: DraftFields, rules: list[AddRule]
) -> tuple[ScopeVersion, bool]:
    """Create or update the draft and add rules as one change: all of it is saved, or none.

    A half-saved draft is dangerous (an include without its exclusions), and so is an expiry the
    caller supplied but that was not stored. Returns the draft and whether it was created.
    """
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP, action="scope.draft", subject_type="scope_version", engagement_id=eng.id
    )
    with ctx.write():
        existing = repo.get_scope_by_status(ctx.conn, eng.id, ScopeStatus.DRAFT)
        if existing is None:
            create_draft(ctx, eng.id, fields)
        else:
            update_draft(ctx, eng.id, fields, existing.row_version)
        for rule in rules:
            add_rule(ctx, eng.id, rule)
        return _draft(ctx, eng.id), existing is None


def remove_rule(ctx: ServiceContext, engagement_id: str, rule_id: str) -> None:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP,
        action="scope.remove_rule",
        subject_type="scope_rule",
        subject_id=rule_id,
        engagement_id=eng.id,
    )
    draft = _draft(ctx, eng.id)
    with ctx.write() as conn:
        cur = conn.execute(
            "DELETE FROM scope_rule WHERE id = ? AND scope_version_id = ? AND engagement_id = ?",
            (rule_id, draft.id, eng.id),
        )
        if cur.rowcount != 1:
            raise NotFound("rule not found in the current draft")
        conn.execute(
            "UPDATE scope_version SET row_version = row_version + 1 WHERE id = ?", (draft.id,)
        )
        ctx.audit(
            action="scope.remove_rule",
            subject_type="scope_rule",
            subject_id=rule_id,
            engagement_id=eng.id,
            detail={"scope_version_id": draft.id},
        )


def approve(
    ctx: ServiceContext,
    engagement_id: str,
    scope_version_id: str,
    expected_row_version: int,
) -> ScopeVersion:
    """Approve a draft. Human designated approvers only, never an AI client."""
    eng = ctx.engagement(engagement_id)
    action = "scope.approve"
    ctx.require(
        Permission.APPROVE_SCOPE,
        action=action,
        subject_type="scope_version",
        subject_id=scope_version_id,
        engagement_id=eng.id,
    )
    if not repo.is_approver(ctx.conn, eng.id, ctx.actor.id):
        raise ctx.deny(
            f"{ctx.actor.label} is not a designated approver for this engagement",
            action=action,
            subject_type="scope_version",
            subject_id=scope_version_id,
            engagement_id=eng.id,
        )
    sv = repo.get_scope_version(ctx.conn, eng.id, scope_version_id)
    if sv is None:
        raise NotFound("scope version not found for this engagement")
    if sv.status is not ScopeStatus.DRAFT:
        raise InvalidTransition(f"only drafts can be approved (status is '{sv.status.value}')")
    if sv.row_version != expected_row_version:
        raise Conflict(
            "draft changed since you reviewed it; review the current version",
            expected_row_version=expected_row_version,
            current_row_version=sv.row_version,
        )
    problems = []
    if not sv.source_ref.strip():
        problems.append("source_ref (reference to the scope document) is required")
    if not any(r.effect is RuleEffect.INCLUDE for r in sv.rules):
        problems.append("at least one include rule is required")
    if sv.expires_at is not None and utcnow() >= parse_text(sv.expires_at):
        problems.append("expires_at is in the past")
    if problems:
        raise ValidationFailed(
            "draft cannot be approved: " + "; ".join(problems), problems=problems
        )
    now = now_text()
    with ctx.write() as conn:
        previous = repo.get_scope_by_status(conn, eng.id, ScopeStatus.APPROVED)
        if previous is not None:
            conn.execute(
                "UPDATE scope_version SET status = 'superseded'"
                " WHERE id = ? AND status = 'approved'",
                (previous.id,),
            )
        cur = conn.execute(
            "UPDATE scope_version SET status = 'approved', approved_at = ?, approved_by = ?,"
            " row_version = row_version + 1"
            " WHERE id = ? AND engagement_id = ? AND status = 'draft' AND row_version = ?",
            (now, ctx.actor.id, sv.id, eng.id, expected_row_version),
        )
        if cur.rowcount != 1:
            raise Conflict("draft was modified concurrently; review again")
        approved = repo.get_scope_version(conn, eng.id, sv.id)
        assert approved is not None
        stale = history.mark_stale_for_scope(ctx, eng.id, approved)
        ctx.audit(
            action=action,
            subject_type="scope_version",
            subject_id=sv.id,
            engagement_id=eng.id,
            detail={
                "version_no": sv.version_no,
                "rules": len(sv.rules),
                "superseded": previous.id if previous else None,
                "source_ref": sv.source_ref,
                "obligations_marked_stale": stale["obligations_marked_stale"],
                "change_records": stale["change_records"],
            },
        )
    return repo.get_scope_version(ctx.conn, eng.id, sv.id)  # type: ignore[return-value]


def withdraw_draft(ctx: ServiceContext, engagement_id: str) -> ScopeVersion:
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.SETUP,
        action="scope.withdraw",
        subject_type="scope_version",
        engagement_id=eng.id,
    )
    draft = _draft(ctx, eng.id)
    with ctx.write() as conn:
        conn.execute(
            "UPDATE scope_version SET status = 'withdrawn', row_version = row_version + 1"
            " WHERE id = ? AND status = 'draft'",
            (draft.id,),
        )
        ctx.audit(
            action="scope.withdraw",
            subject_type="scope_version",
            subject_id=draft.id,
            engagement_id=eng.id,
            detail={"version_no": draft.version_no},
        )
    return repo.get_scope_version(ctx.conn, eng.id, draft.id)  # type: ignore[return-value]


def classify(
    ctx: ServiceContext,
    engagement_id: str,
    target: str,
    *,
    activity: str | None = None,
    asset_id: bool = False,
    preview_draft: bool = False,
    now: datetime | None = None,
) -> ScopeDecision:
    """Classify a proposed target against the approved scope (or preview the draft)."""
    eng = ctx.engagement(engagement_id)
    ctx.require(
        Permission.VIEW,
        action="scope.classify",
        subject_type="scope_decision",
        engagement_id=eng.id,
    )
    status = ScopeStatus.DRAFT if preview_draft else ScopeStatus.APPROVED
    sv = repo.get_scope_by_status(ctx.conn, eng.id, status)
    decision = scope_policy.classify(
        engagement_id=eng.id,
        engagement_status=eng.status,
        scope=sv,
        target=target,
        now=now or utcnow(),
        asset_id=asset_id,
        activity=activity,
    )
    with ctx.write():
        ctx.audit(
            action="scope.classify",
            subject_type="scope_decision",
            subject_id=None,
            engagement_id=eng.id,
            detail={
                "target": target[:512],
                "decision": decision.decision.value,
                "scope_version_id": decision.scope_version_id,
                "matched_rule_ids": list(decision.matched_rule_ids),
                "preview": preview_draft,
            },
        )
    return decision
