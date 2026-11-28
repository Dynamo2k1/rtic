from __future__ import annotations

import json

import pytest

from rtic.evidence.redaction import MARKER_RE, Redactor, is_sensitive_name

KEY = b"k" * 32


def r() -> Redactor:
    return Redactor(KEY)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("Authorization", "Bearer abc.def.ghi-RTICFAKE"),
        ("Proxy-Authorization", "Basic RTICFAKE"),
        ("X-API-Key", "RTICFAKE"),
        ("X-CSRF-Token", "RTICFAKE"),
        ("X-Custom-Session-Id", "RTICFAKE"),
    ],
)
def test_sensitive_headers_fully_redacted(name: str, value: str) -> None:
    out = r().header(name, value)
    assert "RTICFAKE" not in out and MARKER_RE.fullmatch(out)


def test_cookie_names_kept_values_redacted() -> None:
    out = r().header("Cookie", "session=RTICFAKE1; theme=dark")
    assert out.startswith("session=[REDACTED:cookie:") and "; theme=[REDACTED:cookie:" in out
    assert "RTICFAKE" not in out and "dark" not in out


def test_set_cookie_keeps_attributes() -> None:
    out = r().header("Set-Cookie", "sid=RTICFAKE; Path=/; HttpOnly")
    assert out.endswith("; Path=/; HttpOnly") and "RTICFAKE" not in out


def test_query_and_form_fields() -> None:
    q = r().query_string("page=2&api_key=RTICFAKE&next=%2Fhome")
    assert "page=2" in q and "next=%2Fhome" in q and "RTICFAKE" not in q
    form = r().body("password=RTICFAKE&user=alice", "application/x-www-form-urlencoded")
    assert "user=alice" in form and "RTICFAKE" not in form


def test_json_body_nested_and_numeric() -> None:
    body = json.dumps(
        {
            "user": {"name": "a", "password": "RTICFAKE", "pin_code": 1234},
            "items": [{"token": "RTICFAKE2"}],
            "note": "x",
        }
    )
    out = json.loads(r().body(body, "application/json"))
    assert out["user"]["name"] == "a" and out["note"] == "x"
    assert "RTICFAKE" not in json.dumps(out)
    assert MARKER_RE.fullmatch(out["user"]["pin_code"])


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "jwt"),
        ("key AKIAABCDEFGHIJKLMNOP here", "aws_key"),
        ("ghp_" + "a" * 36, "github_token"),
        ("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", "private_key"),
        ("mail bob@example.test now", "email"),
        ("https://user:pass@host.example.test/", "url_credentials"),
        ("Authorization: Bearer abcdefghijklmnop", "bearer"),
    ],
)
def test_value_patterns(text: str, reason: str) -> None:
    red = r()
    out = red.scrub_text(text)
    assert f"[REDACTED:{reason}:" in out
    assert red.counts[reason] >= 1


@pytest.mark.parametrize(
    "name",
    [
        "shipping",
        "assignee",
        "author",
        "mapping",
        "description",
        "page",
        "username",
        "display_name",
    ],
)
def test_ordinary_names_not_sensitive(name: str) -> None:
    assert not is_sensitive_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "user_password",
        "api-key",
        "AccessToken",
        "client_secret",
        "sessionid",
        "otp",
        "csrf_token",
        "auth",
    ],
)
def test_sensitive_names(name: str) -> None:
    assert is_sensitive_name(name)


def test_fingerprint_is_stable_and_keyed() -> None:
    a = Redactor(KEY).marker("secret", "x")
    b = Redactor(KEY).marker("secret", "x")
    c = Redactor(b"z" * 32).marker("secret", "x")
    assert a == b and a != c


def test_malformed_json_body_still_scrubbed() -> None:
    out = r().body('{"password": "RTICFAKE", "user": "a", broken', "application/json")
    assert "broken" in out and '"user": "a"' in out
    assert "RTICFAKE" not in out


@pytest.mark.parametrize(
    "body",
    [
        "api_key=RTICFAKE1 page=2",
        "secret: RTICFAKE1",
        "<login><password>RTICFAKE1</password><user>a</user></login>",
        "<soap:Token>RTICFAKE1</soap:Token>",
    ],
)
def test_unparsed_text_bodies(body: str) -> None:
    out = r().body(body, "text/plain")
    assert "RTICFAKE" not in out
