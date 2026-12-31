from __future__ import annotations

import json
import time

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


@pytest.mark.parametrize(
    "text",
    [
        "sent Authorization: Bearer RTICFAKEtoken123 to the API",
        "authorization: bearer RTICFAKE1",  # shorter than the generic bearer pattern
        "Authorization: Token RTICFAKEtoken123",
        "Authorization: RTICFAKEtoken123",
        "Proxy-Authorization: Basic RTICFAKEdXNlcg==",
        'Authorization: Digest username="u", realm="r", response="RTICFAKEresponse"',
        "Authorization: AWS4-HMAC-SHA256 Credential=x/y, SignedHeaders=host, Signature=RTICFAKE1",
        "curl -H 'Authorization: Bearer RTICFAKEtoken123' https://a.example.test/",
        'headers = {"Authorization": "Bearer RTICFAKEtoken123"}',
        "GET / HTTP/1.1\r\nHost: a.example.test\r\nAuthorization: Custom a RTICFAKE1\r\n\r\n",
        "Cookie: theme=RTICFAKE1; lang=RTICFAKE2",
        "curl -b x -H 'cookie: a=b; plain=RTICFAKE1' https://a.example.test/",
        "Set-Cookie: plain=RTICFAKE1; Path=/; HttpOnly",
        "X-Api-Key: RTICFAKE1 RTICFAKE2",
    ],
)
def test_pasted_headers_in_free_text_leave_no_secret(text: str) -> None:
    out = Redactor(b"k" * 32).scrub_unparsed(text)
    assert "RTICFAKE" not in out and "[REDACTED:" in out, out


def test_free_text_around_a_header_stays_readable() -> None:
    r = Redactor(b"k" * 32)
    out = r.scrub_unparsed("As user A, sent Authorization: Bearer RTICFAKEtoken123 to /orders/1.")
    assert out.startswith("As user A, sent Authorization: [REDACTED:")
    assert out.endswith("] to /orders/1.")
    assert out.count("[REDACTED:") == 1
    out = r.scrub_unparsed("Set-Cookie: sid=RTICFAKE1; Path=/; HttpOnly\nThe flag was present.")
    assert "Path=/; HttpOnly\nThe flag was present." in out and "sid=" in out
    host = "GET / HTTP/1.1\nHost: a.example.test\nAuthorization: Bearer RTICFAKE1\n\nbody text"
    out = r.scrub_unparsed(host)
    assert "Host: a.example.test\n" in out and out.endswith("\n\nbody text")
    plain = "The authorization check was missing: any user could read the order."
    assert r.scrub_unparsed(plain) == plain


def test_redacting_twice_changes_nothing() -> None:
    r = Redactor(b"k" * 32)
    once = r.scrub_unparsed("Cookie: a=RTICFAKE1; b=2\nAuthorization: Bearer RTICFAKEtoken123")
    assert r.scrub_unparsed(once) == once


def test_a_sentence_about_authorization_is_not_a_header() -> None:
    text = "Authorization: not enforced on this path for user B."
    assert "enforced on this path for user B." in Redactor(b"k" * 32).scrub_unparsed(text)


def test_header_scan_is_linear_on_hostile_input() -> None:
    r = Redactor(b"k" * 32)
    start = time.perf_counter()
    for unit in ("'Cookie: ", "Cookie: a=", "a=b;", "Authorization: ", "\n> ", "Cookie: a=b; "):
        r.scrub_unparsed(unit * 6000)
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    "text",
    [
        "https://a.example.test/?token=RTICFAKE1",
        "see https://a.example.test/cb?access_token=RTICFAKE1&state=2 for details",
        "url=https://a.example.test/?api_key=RTICFAKE1",
        "note:password=RTICFAKE1",
        "a=b:c=d:secret=RTICFAKE1",
        'password="two words RTICFAKE1"',
        'Example: "password": "RTICFAKE1"',
        "Example:\n'password': 'RTICFAKE1'",
        'data="token=RTICFAKE1"',
        r"{\"password\": \"RTICFAKE1\"}",
        'a = "b" : "secret" = "RTICFAKE1"',
    ],
)
def test_a_harmless_name_does_not_hide_the_secret_after_it(text: str) -> None:
    out = Redactor(KEY).scrub_unparsed(text)
    assert "RTICFAKE1" not in out and "[REDACTED:sensitive_field:" in out
    assert Redactor(KEY).scrub_unparsed(out) == out  # markers are left alone


def test_scrubbing_long_chains_of_names_stays_fast() -> None:
    started = time.perf_counter()
    Redactor(KEY).scrub_unparsed("a:" * 200_000)
    assert time.perf_counter() - started < 5
