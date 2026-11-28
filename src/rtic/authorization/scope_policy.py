"""Deterministic scope classification (spec §9).

``classify`` is a pure function over a scope version and its rules, which keeps it trivially
testable and identical across every transport. Decision order:

1. No scope version, or one that is not approved, unexpired and effective: ``deny`` for new work.
   A draft can be *previewed*, but the preview never authorizes work.
2. The target cannot be normalized without guessing: ``needs_review``.
3. Any exclusion that definitely matches: ``deny``. An exclusion that might match: ``needs_review``.
4. An inclusion that definitely matches: ``allow``. One that might match: ``needs_review``.
5. Otherwise ``deny`` (not in scope). An empty scope authorizes nothing.

Activity labels are checked after the target: a prohibited activity gives ``deny``, and an activity
outside a non-empty permitted list gives ``needs_review``.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import Enum
from functools import lru_cache

from rtic.authorization.targets import (
    AmbiguousTarget,
    NormalizedRule,
    Target,
    parse_rule,
    parse_target,
    path_has_prefix,
)
from rtic.domain.clock import parse_text, to_text
from rtic.domain.enums import Decision, EngagementStatus, RuleEffect, RuleKind, ScopeStatus
from rtic.domain.models import ScopeDecision, ScopeRule, ScopeVersion

POLICY_ENGINE_VERSION = "scope-policy/1"


class Match(Enum):
    NO = 0
    MAYBE = 1
    YES = 2


def _min(a: Match, b: Match) -> Match:
    return a if a.value <= b.value else b


@lru_cache(maxsize=4096)
def _parsed(value_raw: str, kind: RuleKind) -> NormalizedRule:
    return parse_rule(value_raw, kind)


def _host_match(rule: ScopeRule, target: Target) -> Match:
    nr = _parsed(rule.value_raw, rule.kind)
    if rule.kind is RuleKind.ASSET_ID:
        return Match.YES if target.asset_id == nr.value_norm else Match.NO
    if target.asset_id is not None:
        return Match.NO
    if rule.kind is RuleKind.HOST:
        if nr.ip is not None:
            return Match.YES if target.ip == nr.ip else Match.NO
        return Match.YES if target.host is not None and target.host == nr.host else Match.NO
    if rule.kind is RuleKind.DOMAIN_SUFFIX:
        if target.host is not None and nr.host is not None and target.host.endswith("." + nr.host):
            return Match.YES
        return Match.NO
    if rule.kind is RuleKind.CIDR:
        if target.ip is None or nr.network is None:
            return Match.NO
        if target.ip.version != nr.network.version:
            return Match.NO
        net: ipaddress.IPv4Network | ipaddress.IPv6Network = nr.network
        return Match.YES if target.ip in net else Match.NO
    if rule.kind is RuleKind.URL_PREFIX:
        same_host = (nr.ip is not None and target.ip == nr.ip) or (
            nr.host is not None and target.host == nr.host
        )
        if not same_host:
            return Match.NO
        result: Match = Match.YES
        if target.scheme is None:
            result = _min(result, Match.MAYBE)
        elif target.scheme != nr.scheme:
            return Match.NO
        if nr.port is not None:
            if target.port is None:
                result = _min(result, Match.MAYBE)
            elif target.port != nr.port:
                return Match.NO
        if nr.path is not None and nr.path != "/":
            if target.path is None:
                result = _min(result, Match.MAYBE)  # bare host: only part of it is in scope
            elif target.path_ambiguous:
                result = _min(result, Match.MAYBE)
            elif not path_has_prefix(target.path, nr.path):
                return Match.NO
        return result
    return Match.NO  # pragma: no cover - exhaustive enum


def rule_matches(rule: ScopeRule, target: Target) -> Match:
    base = _host_match(rule, target)
    if base is Match.NO:
        return base
    result: Match = base
    if rule.ports is not None:
        if target.port is None:
            result = _min(result, Match.MAYBE)
        elif not any(r.contains(target.port) for r in rule.ports):
            return Match.NO
    if rule.schemes is not None:
        if target.scheme is None:
            result = _min(result, Match.MAYBE)
        elif target.scheme not in rule.schemes:
            return Match.NO
    return result


def _normalize_activity(value: str) -> str:
    return " ".join(value.strip().lower().split())


def classify(
    *,
    engagement_id: str,
    engagement_status: EngagementStatus,
    scope: ScopeVersion | None,
    target: str,
    now: datetime,
    asset_id: bool = False,
    activity: str | None = None,
) -> ScopeDecision:
    reasons: list[str] = []
    authorizes = True

    def result(
        decision: Decision,
        normalized: dict[str, object] | None = None,
        matched: tuple[str, ...] = (),
    ) -> ScopeDecision:
        final = decision
        if decision is Decision.ALLOW and not authorizes:
            final = Decision.DENY
        return ScopeDecision(
            decision=final,
            target=target[:2048],
            normalized_target=normalized,
            matched_rule_ids=matched,
            reasons=tuple(reasons),
            engagement_id=engagement_id,
            scope_version_id=scope.id if scope else None,
            scope_version_no=scope.version_no if scope else None,
            scope_status=scope.status if scope else None,
            authorizes_new_work=final is Decision.ALLOW,
            evaluated_at=to_text(now),
            policy_engine_version=POLICY_ENGINE_VERSION,
        )

    if scope is None:
        reasons.append("engagement has no approved scope version; nothing is authorized")
        return result(Decision.DENY)
    if scope.status is not ScopeStatus.APPROVED:
        authorizes = False
        reasons.append(
            f"scope version {scope.version_no} is '{scope.status.value}', not approved: "
            "preview only, does not authorize work"
        )
    if engagement_status is EngagementStatus.CLOSED:
        authorizes = False
        reasons.append("engagement is closed")
    if scope.expires_at is not None and now >= parse_text(scope.expires_at):
        authorizes = False
        reasons.append(f"scope authorization expired at {scope.expires_at}")
    if scope.effective_from is not None and now < parse_text(scope.effective_from):
        authorizes = False
        reasons.append(f"scope is not effective until {scope.effective_from}")

    try:
        t = parse_target(target, asset_id=asset_id)
    except AmbiguousTarget as exc:
        reasons.append(f"target could not be normalized unambiguously: {exc}")
        return result(Decision.NEEDS_REVIEW if authorizes else Decision.DENY)
    normalized = t.describe()
    reasons.extend(t.notes)

    excludes = [r for r in scope.rules if r.effect is RuleEffect.EXCLUDE]
    includes = [r for r in scope.rules if r.effect is RuleEffect.INCLUDE]

    ex_yes = [r.id for r in excludes if rule_matches(r, t) is Match.YES]
    if ex_yes:
        reasons.append("explicitly excluded by rule(s): " + ", ".join(ex_yes))
        return result(Decision.DENY, normalized, tuple(ex_yes))
    ex_maybe = [r.id for r in excludes if rule_matches(r, t) is Match.MAYBE]

    in_yes = [r.id for r in includes if rule_matches(r, t) is Match.YES]
    in_maybe = [r.id for r in includes if rule_matches(r, t) is Match.MAYBE]

    if not includes:
        reasons.append("scope has no include rules; an empty scope authorizes nothing")
        return result(Decision.DENY, normalized)

    if ex_maybe:
        reasons.append(
            "may be covered by exclusion(s) "
            + ", ".join(ex_maybe)
            + " (port, scheme or path not determinable from the target)"
        )
        return result(
            Decision.NEEDS_REVIEW if authorizes else Decision.DENY,
            normalized,
            tuple(ex_maybe + in_yes + in_maybe),
        )

    if in_yes:
        if t.path_ambiguous:
            reasons.append("path uses ambiguous encoding or dot segments")
            return result(
                Decision.NEEDS_REVIEW if authorizes else Decision.DENY, normalized, tuple(in_yes)
            )
        decision = Decision.ALLOW
        reasons.append("included by rule(s): " + ", ".join(in_yes))
    elif in_maybe:
        reasons.append(
            "partially matches inclusion(s) "
            + ", ".join(in_maybe)
            + "; port, scheme or path needed to decide"
        )
        return result(
            Decision.NEEDS_REVIEW if authorizes else Decision.DENY, normalized, tuple(in_maybe)
        )
    else:
        reasons.append("no include rule matches")
        return result(Decision.DENY, normalized)

    if activity is not None:
        act = _normalize_activity(activity)
        prohibited = {_normalize_activity(a) for a in scope.prohibited_activities}
        permitted = {_normalize_activity(a) for a in scope.permitted_activities}
        if act in prohibited:
            reasons.append(f"activity '{act}' is prohibited by this scope version")
            return result(Decision.DENY, normalized, tuple(in_yes))
        if permitted and act not in permitted:
            reasons.append(f"activity '{act}' is not in the permitted list; human review needed")
            return result(
                Decision.NEEDS_REVIEW if authorizes else Decision.DENY, normalized, tuple(in_yes)
            )
    return result(decision, normalized, tuple(in_yes))
