"""Policy-driven redaction applied before anything is persisted (ADR-0006).

Redacted values become ``[REDACTED:<reason>:<fingerprint>]``. The fingerprint is a truncated
HMAC-SHA256 under a per-workspace key, so identical secrets can be correlated across records
without being revealed or brute-forced offline from the database alone.

This is pattern- and name-based. It reduces exposure and does not guarantee that every secret is
found (documented limitation).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

# 2: URL-valued headers (Location, Referer) redacted. 3: whole header values in free text redacted.
REDACTION_POLICY_VERSION = "redaction/3"
# Headers whose value is a URL. Their query values can carry tokens (for example a redirect).
URL_HEADERS = frozenset({"location", "content-location", "referer"})
KEY_FILE = "redaction.key"
MARKER_RE = re.compile(r"\[REDACTED:[a-z_]+:[0-9a-f]{12}\]")

# Header names whose values are always redacted.
SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-goog-api-key",
        "x-session-id",
        "x-refresh-token",
    }
)

# Field-name fragments (compared after lowercasing and removing '-', '_', '.').
_SENSITIVE_NAME_FRAGMENTS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "session",
    "sessid",
    "auth",
    "credential",
    "otp",
    "mfacode",
    "verificationcode",
    "resetcode",
    "authcode",
    "pincode",
    "ssn",
    "cardnumber",
    "cvv",
    "cvc",
    "signature",
    "jwt",
    "bearer",
    "cookie",
    "nonce",
)
# Names that contain a fragment but are routinely harmless (kept to reduce false positives).
_NAME_ALLOWLIST = frozenset({"author", "authorname", "authors", "authority"})

_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S
        ),
    ),
    # The look-ahead reads a run of these characters once and skips it if no second part follows.
    # Trying every "eyJ" in a long run would read the rest of the run again each time.
    (
        "jwt",
        re.compile(
            r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{5,}\.)(?P<before>[A-Za-z0-9_-]*?)"
            r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"
        ),
    ),
    ("bearer", re.compile(r"(?i)\b(bearer|basic|digest|negotiate|ntlm)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("url_credentials", re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")),
    # Every run of these characters is consumed once, with or without an address in it (the
    # replacer skips it if not). Searching for the address alone would read a long run such as
    # "a.a.a." again from every position.
    (
        "email",
        re.compile(r"[A-Za-z0-9._%+-]+(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9]))?"),
    ),
)


# key: value / key=value pairs in unparsed text ("password": "x", token=x, secret: x)
# A name before ':' or '='. Only the name is matched, so a harmless one ("https:", "url=") cannot
# hide a sensitive one inside its value. Existing markers are matched first and left alone.
_NAME_RE = re.compile(
    MARKER_RE.pattern + r"""|(?P<name>[A-Za-z0-9_.\-]{1,64})(?:\\*["'])?\s*[:=]"""
)
_VALUE_OPEN_RE = re.compile(r"""\s*\\*(?P<quote>["']?)""")
_PLAIN_VALUE_RE = re.compile(r"""[^"'&\s,;}<>]{1,4096}""")
_QUOTED_VALUE_RE = {q: re.compile(rf"[^{q}\r\n]{{1,4096}}") for q in "\"'"}
# A header copied into free text: a line of an HTTP message, or a quoted one ('Cookie: a=b' in a
# curl command, "Authorization": "x" in code). Its value runs to the end of the line or quote.
_HEADER_RE = re.compile(
    r"""(?im)(?P<open>^[ \t>]*|["'])(?P<name>"""
    + "|".join(sorted(SENSITIVE_HEADERS, key=len, reverse=True))
    + r""")(?P<close>["']?)[ \t]*:[ \t]*(?P<vq>["']?)"""
)
# The same in the middle of a sentence, where the end of the value has to be guessed.
_AUTH_INLINE_RE = re.compile(
    r"""(?i)(?P<head>\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?)(?P<value>(?:(?:bearer|basic|"""
    r"""digest|negotiate|ntlm|token|api-?key|hmac|aws4-hmac-sha256)\s+)?[^\s"'<>,;]*[^\s"'<>,;.)])"""
)
_COOKIE_INLINE_RE = re.compile(
    r"""(?i)(?P<head>\b(?P<set>set-)?cookie\s*:\s*)"""
    r"""(?P<value>[^=\s;"']+=[^\s;"']*(?:;[ \t]*[^=\s;"']+=[^\s;"']*)*)"""
)
# "Authorization: not enforced on this path" is a sentence, not a header.
_PROSE_RE = re.compile(r"(?!(?:bearer|basic|digest|token|hmac)\b)[a-z]+(?: [\w/.,'()-]{1,16}){2,}")
_REDACTED_VALUE_RE = re.compile(rf"(?:[^=\s]{{1,64}}=)?{MARKER_RE.pattern}")
# <password>x</password> style elements
_XML_RE = re.compile(r"<(?P<name>[A-Za-z0-9_.:\-]{1,64})>(?P<value>[^<]{1,4096})</(?P=name)>")


def _norm_name(name: str) -> str:
    return re.sub(r"[-_.\s\[\]]", "", name.lower())


def is_sensitive_name(name: str) -> bool:
    n = _norm_name(name)
    if not n or n in _NAME_ALLOWLIST:
        return False
    return any(frag in n for frag in _SENSITIVE_NAME_FRAGMENTS)


def load_or_create_key(workspace_root: Path) -> bytes:
    path = workspace_root / KEY_FILE
    if path.exists():
        data = path.read_bytes()
        if len(data) != 32:
            raise ValueError("redaction key file is corrupt (expected 32 bytes)")
        return data
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


@dataclass
class Redactor:
    key: bytes
    redact_email: bool = True
    counts: Counter[str] = field(default_factory=Counter)

    # ------------------------------------------------------------- primitives

    def marker(self, value: str, reason: str) -> str:
        fp = hmac.new(self.key, value.encode("utf-8", "surrogatepass"), hashlib.sha256)
        self.counts[reason] += 1
        return f"[REDACTED:{reason}:{fp.hexdigest()[:12]}]"

    def _replacer(self, reason: str) -> Callable[[re.Match[str]], str]:
        if reason == "email":
            return lambda m: self.marker(m[0], reason) if "@" in m[0] else m[0]
        if reason == "jwt":
            return lambda m: m["before"] + self.marker(m[0][len(m["before"]) :], reason)
        return lambda m: self.marker(m[0], reason)

    def scrub_text(self, text: str) -> str:
        """Redact secret-shaped substrings in free text."""
        out = text
        for reason, pattern in _VALUE_PATTERNS:
            if reason == "email" and not (self.redact_email and "@" in out):
                continue
            out = pattern.sub(self._replacer(reason), out)
        return out

    def principal(self, name: str, domain: str) -> str:
        """A directory principal name (``ACCOUNT@DOMAIN``) identifies the object under assessment;
        it is not an e-mail address. Only the exact owning-domain suffix is exempt from the e-mail
        pattern; the account part and any other text are scrubbed as usual."""
        local, sep, suffix = name.rpartition("@")
        if sep and suffix.lower() == domain.lower() and "@" not in local:
            return f"{self.scrub_text(local)}@{suffix}"
        return self.scrub_text(name)

    def scrub_unparsed(self, text: str) -> str:
        """For bodies that could not be parsed: redact sensitive name/value pairs, then patterns."""

        def xml(m: re.Match[str]) -> str:
            if not is_sensitive_name(m.group("name").split(":")[-1]):
                return m.group(0)
            name = m.group("name")
            return f"<{name}>{self.marker(m.group('value'), 'sensitive_field')}</{name}>"

        return self.scrub_text(_XML_RE.sub(xml, self._pairs(self._pasted_headers(text))))

    def _pairs(self, text: str) -> str:
        """Redact the value after every sensitive name."""
        out: list[str] = []
        done = pos = 0
        while m := _NAME_RE.search(text, pos):
            pos = m.end()
            if not m["name"] or not is_sensitive_name(m["name"]):
                continue
            opened = _VALUE_OPEN_RE.match(text, pos)
            quote_char = opened["quote"] if opened else ""
            value_re = _QUOTED_VALUE_RE[quote_char] if quote_char else _PLAIN_VALUE_RE
            v = value_re.match(text, opened.end() if opened else pos)
            if not v:
                continue
            pos = v.end()
            if not _REDACTED_VALUE_RE.fullmatch(v[0]):
                out += [text[done : v.start()], self.marker(v[0], "sensitive_field")]
                done = pos
        return "".join([*out, text[done:]])

    def _pasted_headers(self, text: str) -> str:
        out: list[str] = []
        pos = 0
        while m := _HEADER_RE.search(text, pos):
            quote_char = m["vq"] or ("" if m["close"] else m["open"].strip(" \t>"))
            end = re.compile(rf"(?<!\\){quote_char}|[\r\n]" if quote_char else r"[\r\n]|$").search(
                text, m.end()
            )
            stop = end.start() if end else len(text)
            value = text[m.end() : stop]
            if not (quote_char or m["close"]) and _PROSE_RE.fullmatch(value.strip()):
                red = value
            else:
                red = self._header_once(m["name"], value)
            out += [text[pos : m.end()], red]
            pos = stop
        rest = "".join([*out, text[pos:]])
        rest = _COOKIE_INLINE_RE.sub(
            lambda m: m["head"] + self.cookie_header(m["value"], set_cookie=bool(m["set"])), rest
        )
        return _AUTH_INLINE_RE.sub(
            lambda m: m["head"] + self._header_once("authorization", m["value"]), rest
        )

    def _header_once(self, name: str, value: str) -> str:
        return value if MARKER_RE.fullmatch(value.strip()) else self.header(name, value)

    def field_value(self, name: str, value: str) -> str:
        if is_sensitive_name(name) and value != "":
            return self.marker(value, "sensitive_field")
        return self.scrub_text(value)

    # ------------------------------------------------------------- structured

    def header(self, name: str, value: str) -> str:
        lname = name.strip().lower()
        if lname in ("cookie", "set-cookie"):
            return self.cookie_header(value, set_cookie=lname == "set-cookie")
        if lname in SENSITIVE_HEADERS or is_sensitive_name(lname):
            return self.marker(value, "sensitive_header") if value else value
        if lname in URL_HEADERS:
            return self.url(value)
        return self.scrub_text(value)

    def url(self, value: str) -> str:
        """Absolute or relative URL: credentials in the authority and query values redacted."""
        try:
            parts = urlsplit(value.strip())
        except ValueError:
            return self.scrub_text(value.split("?", 1)[0])
        netloc = parts.netloc
        if "@" in netloc:
            userinfo, _, hostport = netloc.rpartition("@")
            netloc = self.marker(userinfo, "url_credentials") + "@" + hostport
        prefix = f"{parts.scheme}:" if parts.scheme else ""
        prefix += f"//{netloc}" if netloc or value.strip().startswith("//") else ""
        out = prefix + self.scrub_text(parts.path)
        if parts.query:
            out += "?" + self.query_string(parts.query)
        return out  # fragments are dropped: they never reach the server

    def cookie_header(self, value: str, *, set_cookie: bool = False) -> str:
        """Keep cookie names (useful metadata), redact every value."""
        parts = value.split(";")
        out: list[str] = []
        for i, part in enumerate(parts):
            name, sep, val = part.partition("=")
            if set_cookie and i > 0:
                out.append(part.strip())  # attributes: Path, Secure, HttpOnly, Expires...
                continue
            if sep:
                val = val.strip()
                masked = val if not val or MARKER_RE.fullmatch(val) else self.marker(val, "cookie")
                out.append(f"{name.strip()}={masked}")
            else:
                out.append(part.strip())
        return "; ".join(p for p in out if p)

    def query_string(self, query: str) -> str:
        if not query:
            return query
        pairs = parse_qsl(query, keep_blank_values=True)
        return "&".join(
            f"{quote(k, safe='[]._-~')}={quote(self.field_value(k, v), safe='[]:._-~')}"
            for k, v in pairs
        )

    def json_value(self, value: Any, key: str | None = None, depth: int = 0) -> Any:
        if depth > 32:
            return "[TRUNCATED:depth]"
        if isinstance(value, dict):
            return {str(k): self.json_value(v, str(k), depth + 1) for k, v in value.items()}
        if isinstance(value, list):
            return [self.json_value(v, key, depth + 1) for v in value]
        if isinstance(value, str):
            return self.field_value(key, value) if key is not None else self.scrub_text(value)
        if isinstance(value, (int, float)) and key is not None and is_sensitive_name(key):
            return self.marker(str(value), "sensitive_field")
        return value

    def body(self, text: str, media_type: str | None) -> str:
        mt = (media_type or "").split(";")[0].strip().lower()
        if mt.endswith("json") or mt.endswith("+json") or (not mt and text[:1] in "{["):
            try:
                parsed = json.loads(text)
            except (json.JSONDecodeError, RecursionError):
                return self.scrub_unparsed(text)
            return json.dumps(self.json_value(parsed), ensure_ascii=False, sort_keys=True)
        if mt == "application/x-www-form-urlencoded":
            return self.query_string(text)
        return self.scrub_unparsed(text)

    def summary(self) -> dict[str, int]:
        return dict(sorted(self.counts.items()))


def contains_marker(values: Iterable[str]) -> bool:
    return any(MARKER_RE.search(v) for v in values)
