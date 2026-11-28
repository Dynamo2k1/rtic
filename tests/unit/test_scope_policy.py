from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from rtic.authorization.scope_policy import classify
from rtic.authorization.targets import parse_ports, parse_rule
from rtic.domain.clock import to_text
from rtic.domain.enums import Decision, EngagementStatus, RuleEffect, ScopeStatus
from rtic.domain.models import ScopeRule, ScopeVersion

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def rule(
    effect: str,
    value: str,
    ports: str | None = None,
    schemes: tuple[str, ...] | None = None,
    rid: str | None = None,
) -> ScopeRule:
    nr = parse_rule(value)
    return ScopeRule(
        id=rid or f"scr_{effect}_{value}",
        scope_version_id="scv_x",
        effect=RuleEffect(effect),
        kind=nr.kind,
        value_raw=value,
        value_norm=nr.value_norm,
        ports=parse_ports(ports) if ports else None,
        schemes=schemes,
    )


def scope(
    *rules: ScopeRule,
    status: ScopeStatus = ScopeStatus.APPROVED,
    expires: datetime | None = None,
    effective: datetime | None = None,
    permitted: tuple[str, ...] = (),
    prohibited: tuple[str, ...] = (),
) -> ScopeVersion:
    return ScopeVersion(
        id="scv_x",
        engagement_id="eng_x",
        version_no=3,
        status=status,
        based_on_id=None,
        source_ref="doc",
        source_sha256=None,
        notes="",
        effective_from=to_text(effective) if effective else None,
        expires_at=to_text(expires) if expires else None,
        permitted_activities=permitted,
        prohibited_activities=prohibited,
        constraints_text="",
        retention_text="",
        created_at=to_text(NOW),
        created_by="act_x",
        approved_at=to_text(NOW) if status is ScopeStatus.APPROVED else None,
        approved_by="act_x" if status is ScopeStatus.APPROVED else None,
        row_version=1,
        rules=rules,
    )


def decide(sv: ScopeVersion | None, target: str, **kw: object) -> Decision:
    return classify(
        engagement_id="eng_x",
        engagement_status=kw.pop("status", EngagementStatus.ACTIVE),  # type: ignore[arg-type]
        scope=sv,
        target=target,
        now=NOW,
        **kw,
    ).decision  # type: ignore[arg-type]


STANDARD = scope(
    rule("include", "app.example.test"),
    rule("include", "*.api.example.test"),
    rule("include", "192.0.2.0/24"),
    rule("include", "https://portal.example.test/app"),
    rule("exclude", "admin.api.example.test"),
    rule("exclude", "192.0.2.128/25"),
    rule("exclude", "https://portal.example.test/app/billing"),
)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("app.example.test", Decision.ALLOW),
        ("https://app.example.test/login", Decision.ALLOW),
        ("v1.api.example.test", Decision.ALLOW),
        ("api.example.test", Decision.DENY),  # wildcard does not include the apex
        ("admin.api.example.test", Decision.DENY),  # explicit exclusion wins
        ("https://admin.api.example.test/", Decision.DENY),
        ("192.0.2.10", Decision.ALLOW),
        ("192.0.2.200", Decision.DENY),  # excluded half
        ("198.51.100.1", Decision.DENY),
        ("other.example.test", Decision.DENY),
        ("app.example.test.evil.test", Decision.DENY),
        ("https://portal.example.test/app/home", Decision.ALLOW),
        ("https://portal.example.test/apps", Decision.DENY),  # segment boundary
        ("https://portal.example.test/app/billing/x", Decision.DENY),
        ("http://portal.example.test/app/home", Decision.DENY),  # scheme differs
        ("portal.example.test", Decision.NEEDS_REVIEW),  # bare host, rule is path-limited
        ("https://portal.example.test/app/%2e%2e/billing", Decision.NEEDS_REVIEW),
        ("https://app.example.test/a/../b", Decision.NEEDS_REVIEW),
        ("http://127.1/", Decision.NEEDS_REVIEW),
        ("https://x@app.example.test/", Decision.NEEDS_REVIEW),
    ],
)
def test_standard_scope(target: str, expected: Decision) -> None:
    assert decide(STANDARD, target) is expected


def test_no_scope_denies() -> None:
    assert decide(None, "app.example.test") is Decision.DENY


def test_empty_scope_authorizes_nothing() -> None:
    assert decide(scope(), "app.example.test") is Decision.DENY


def test_exclusion_only_scope_denies() -> None:
    assert decide(scope(rule("exclude", "x.example.test")), "app.example.test") is Decision.DENY


@pytest.mark.parametrize(
    "status", [ScopeStatus.DRAFT, ScopeStatus.SUPERSEDED, ScopeStatus.WITHDRAWN]
)
def test_unapproved_scope_never_allows(status: ScopeStatus) -> None:
    sv = scope(rule("include", "app.example.test"), status=status)
    result = classify(
        engagement_id="e",
        engagement_status=EngagementStatus.ACTIVE,
        scope=sv,
        target="app.example.test",
        now=NOW,
    )
    assert result.decision is Decision.DENY
    assert not result.authorizes_new_work
    assert any("not approved" in r for r in result.reasons)


def test_expired_and_not_yet_effective() -> None:
    expired = scope(rule("include", "app.example.test"), expires=NOW - timedelta(seconds=1))
    assert decide(expired, "app.example.test") is Decision.DENY
    future = scope(rule("include", "app.example.test"), effective=NOW + timedelta(days=1))
    assert decide(future, "app.example.test") is Decision.DENY


def test_closed_engagement_denies() -> None:
    sv = scope(rule("include", "app.example.test"))
    assert decide(sv, "app.example.test", status=EngagementStatus.CLOSED) is Decision.DENY


def test_port_constraints_tristate() -> None:
    sv = scope(rule("include", "app.example.test", ports="443,8443"))
    assert decide(sv, "https://app.example.test/") is Decision.ALLOW
    assert decide(sv, "app.example.test:8443") is Decision.ALLOW
    assert decide(sv, "app.example.test:22") is Decision.DENY
    assert decide(sv, "app.example.test") is Decision.NEEDS_REVIEW  # port unknown


def test_port_limited_exclusion_with_unknown_port_needs_review() -> None:
    sv = scope(rule("include", "app.example.test"), rule("exclude", "app.example.test", ports="22"))
    assert decide(sv, "app.example.test") is Decision.NEEDS_REVIEW
    assert decide(sv, "app.example.test:22") is Decision.DENY
    assert decide(sv, "https://app.example.test/") is Decision.ALLOW


def test_scheme_constraints() -> None:
    sv = scope(rule("include", "app.example.test", schemes=("https",)))
    assert decide(sv, "https://app.example.test/") is Decision.ALLOW
    assert decide(sv, "http://app.example.test/") is Decision.DENY


def test_ip_rule_does_not_match_hostname_and_vice_versa() -> None:
    sv = scope(rule("include", "192.0.2.0/24"))
    assert decide(sv, "app.example.test") is Decision.DENY  # no DNS resolution, ever
    sv2 = scope(rule("include", "app.example.test"))
    assert decide(sv2, "192.0.2.1") is Decision.DENY


def test_asset_id_matching() -> None:
    from rtic.domain.enums import RuleKind

    nr = parse_rule("arn:aws:s3:::bucket-a", RuleKind.ASSET_ID)
    r = ScopeRule(
        id="scr_a",
        scope_version_id="scv_x",
        effect=RuleEffect.INCLUDE,
        kind=nr.kind,
        value_raw="arn:aws:s3:::bucket-a",
        value_norm=nr.value_norm,
    )
    sv = scope(r)
    assert decide(sv, "arn:aws:s3:::bucket-a", asset_id=True) is Decision.ALLOW
    assert decide(sv, "arn:aws:s3:::Bucket-A", asset_id=True) is Decision.DENY


def test_activities() -> None:
    sv = scope(
        rule("include", "app.example.test"),
        permitted=("web testing",),
        prohibited=("denial of service",),
    )
    assert decide(sv, "app.example.test", activity="Web  Testing") is Decision.ALLOW
    assert decide(sv, "app.example.test", activity="denial of service") is Decision.DENY
    assert decide(sv, "app.example.test", activity="social engineering") is Decision.NEEDS_REVIEW


def test_decision_is_explained_and_versioned() -> None:
    d = classify(
        engagement_id="eng_x",
        engagement_status=EngagementStatus.ACTIVE,
        scope=STANDARD,
        target="admin.api.example.test",
        now=NOW,
    )
    assert d.decision is Decision.DENY
    assert d.matched_rule_ids == ("scr_exclude_admin.api.example.test",)
    assert d.scope_version_no == 3
    assert d.policy_engine_version
    assert d.evaluated_at.startswith("2026-11-28T12:00:00")
    assert d.reasons
