from __future__ import annotations

import ipaddress

import pytest
from hypothesis import given
from hypothesis import strategies as st

from rtic.authorization.targets import (
    AmbiguousTarget,
    normalize_path,
    parse_ports,
    parse_rule,
    parse_target,
    path_has_prefix,
)
from rtic.domain.enums import RuleKind
from rtic.errors import ValidationFailed

# ------------------------------------------------------------------ rule parsing


@pytest.mark.parametrize(
    ("value", "kind", "norm"),
    [
        ("App.Example.Test.", RuleKind.HOST, "app.example.test"),
        ("*.api.example.test", RuleKind.DOMAIN_SUFFIX, "api.example.test"),
        ("192.0.2.0/24", RuleKind.CIDR, "192.0.2.0/24"),
        ("2001:db8::/32", RuleKind.CIDR, "2001:db8::/32"),
        ("192.0.2.10", RuleKind.HOST, "192.0.2.10"),
        ("2001:DB8::1", RuleKind.HOST, "[2001:db8::1]"),
        ("HTTPS://App.Example.Test/api/", RuleKind.URL_PREFIX, "https://app.example.test:443/api"),
        ("http://app.example.test:8080", RuleKind.URL_PREFIX, "http://app.example.test:8080/"),
        ("bücher.example.test", RuleKind.HOST, "xn--bcher-kva.example.test"),
    ],
)
def test_rule_normalization(value: str, kind: RuleKind, norm: str) -> None:
    nr = parse_rule(value)
    assert nr.kind is kind
    assert nr.value_norm == norm


@pytest.mark.parametrize(
    "value",
    [
        "app.*.example.test",  # mid-label wildcard
        "*example.test",  # partial-label wildcard
        "*.com",  # too broad
        "*",
        "192.0.2.1/24",  # host bits set
        "https://user@app.example.test/",  # userinfo
        "https://app.example.test/a?b=1",  # query in rule
        "https://app.example.test/%2e%2e/admin",  # ambiguous path
        "127.1",  # non-canonical IPv4
        "0x7f000001",
        "010.0.0.1",
        "app .example.test",
        "",
        "straße.example.test",  # IDNA deviation character
        "::ffff:192.0.2.1",  # IPv4-mapped IPv6
        "fe80::1%eth0",
        "xn--zz.example.test",  # invalid punycode
        "-bad.example.test",
    ],
)
def test_rule_rejects_ambiguous_or_unsupported(value: str) -> None:
    with pytest.raises(ValidationFailed):
        parse_rule(value)


def test_rule_kind_mismatch_rejected() -> None:
    with pytest.raises(ValidationFailed):
        parse_rule("192.0.2.0/24", RuleKind.HOST)


def test_asset_id_rule_is_exact() -> None:
    nr = parse_rule("arn:aws:s3:::Synthetic-Bucket", RuleKind.ASSET_ID)
    assert nr.value_norm == "arn:aws:s3:::Synthetic-Bucket"
    with pytest.raises(ValidationFailed):
        parse_rule("has space", RuleKind.ASSET_ID)


def test_ports() -> None:
    assert [str(p) for p in parse_ports("8443, 80,8000-8100")] == ["80", "8000-8100", "8443"]
    for bad in ("0", "65536", "a", "10-5", "", "080"):
        with pytest.raises(ValidationFailed):
            parse_ports(bad)


# ------------------------------------------------------------------ targets


def test_url_target_defaults_port_and_normalizes() -> None:
    t = parse_target("HTTPS://APP.example.test./api/%7Euser?q=1#frag")
    assert t.host == "app.example.test"
    assert t.scheme == "https"
    assert t.port == 443
    assert t.path == "/api/~user"
    assert not t.path_ambiguous
    assert t.notes


def test_bare_host_and_port() -> None:
    t = parse_target("app.example.test:8443")
    assert (t.host, t.port, t.scheme, t.path) == ("app.example.test", 8443, None, None)


def test_ipv6_forms() -> None:
    assert parse_target("2001:db8::1").ip == ipaddress.ip_address("2001:db8::1")
    t = parse_target("https://[2001:db8::1]:8443/x")
    assert t.ip == ipaddress.ip_address("2001:db8::1") and t.port == 8443


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.test@app.example.test/",
        "https://app.example.test\\@evil.test/",
        "http://127.1/",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "app.example.test:0",
        "app.example.test:99999",
        "app.example.test:+80",
        "https://[2001:db8::1/",
        "ex ample.test",
        "app.example.test/path",
        "http://::ffff:192.0.2.1/",
        "http://[::ffff:192.0.2.1]/",
        "\u0430pp.example.test\u200d",  # Cyrillic a plus zero-width joiner
        "a" * 3000,
    ],
)
def test_ambiguous_targets_raise(target: str) -> None:
    with pytest.raises(AmbiguousTarget):
        parse_target(target)


@pytest.mark.parametrize(
    "path",
    [
        "/a/../admin",
        "/a/./b",
        "/a//b",
        "/a%2fb",
        "/a%5cb",
        "/%2e%2e/admin",
        "/a;jsessionid=1",
        "/a\\b",
        "/a%zz",
    ],
)
def test_ambiguous_paths_flagged(path: str) -> None:
    _, ambiguous = normalize_path(path)
    assert ambiguous


def test_segment_boundary_prefix() -> None:
    assert path_has_prefix("/api", "/api")
    assert path_has_prefix("/api/v1", "/api")
    assert not path_has_prefix("/apix", "/api")
    assert path_has_prefix("/anything", "/")


# ------------------------------------------------------------------ properties

_label = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?", fullmatch=True)


@given(st.lists(_label, min_size=2, max_size=4).filter(lambda ls: not ls[-1].isdigit()))
def test_host_normalization_idempotent(labels: list[str]) -> None:
    host = ".".join(labels)
    t1 = parse_target(host.upper() + ".")
    assert t1.host == host
    assert parse_target(t1.host).host == host  # type: ignore[arg-type]


@given(st.text(max_size=200))
def test_parse_target_never_crashes_unexpectedly(text: str) -> None:
    try:
        t = parse_target(text)
    except AmbiguousTarget:
        return
    # Anything accepted must be fully normalized to ASCII.
    assert t.host is None or t.host.isascii()
    assert t.path is None or t.path.isascii() or t.path_ambiguous


@given(st.text(max_size=120))
def test_parse_rule_only_raises_validation_errors(text: str) -> None:
    try:
        nr = parse_rule(text)
    except ValidationFailed:
        return
    assert nr.value_norm
    # A normalized rule re-parses to itself (canonical form is stable) for non-URL kinds.
    if nr.kind in (RuleKind.HOST, RuleKind.CIDR):
        again = parse_rule(nr.value_norm.strip("[]"))
        assert again.value_norm == nr.value_norm
