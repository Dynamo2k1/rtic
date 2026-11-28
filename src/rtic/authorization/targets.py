"""Deterministic normalization of scope rules and proposed targets.

Design rules:
- Anything ambiguous for a *target* raises ``AmbiguousTarget``. The policy turns that into
  ``needs_review`` and never into ``allow``.
- Anything ambiguous or unsupported for a *rule* (authored by a human) raises
  ``ValidationFailed``, so the human must restate it unambiguously.
- No DNS resolution and no network access of any kind.
"""

from __future__ import annotations

import ipaddress
import re
import string
import unicodedata
from dataclasses import dataclass, field

from rtic.domain.enums import RuleKind
from rtic.domain.models import PortRange
from rtic.errors import ValidationFailed

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_INPUT_LEN = 2048
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]{0,31}$")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?$")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$", re.IGNORECASE)
_UNRESERVED = frozenset(string.ascii_letters + string.digits + "-._~")
# IDNA2003 vs IDNA2008 "deviation" characters: different standards map them differently.
_IDNA_DEVIATIONS = frozenset("ßς‌‍")
_ASSET_ID_RE = re.compile(r"^[\x21-\x7e]{1,2048}$")


class AmbiguousTarget(ValueError):
    """The target cannot be normalized without guessing."""


@dataclass(frozen=True)
class Target:
    raw: str
    host: str | None = None
    ip: IPAddress | None = None
    scheme: str | None = None
    port: int | None = None
    path: str | None = None
    path_ambiguous: bool = False
    asset_id: str | None = None
    notes: tuple[str, ...] = field(default=())

    def describe(self) -> dict[str, object]:
        out: dict[str, object] = {}
        if self.asset_id is not None:
            out["asset_id"] = self.asset_id
        if self.host is not None:
            out["host"] = self.host
        if self.ip is not None:
            out["ip"] = str(self.ip)
        for key in ("scheme", "port", "path"):
            val = getattr(self, key)
            if val is not None:
                out[key] = val
        if self.path_ambiguous:
            out["path_ambiguous"] = True
        return out


# --------------------------------------------------------------------------- hosts


def _check_basic(raw: str) -> str:
    if len(raw) > MAX_INPUT_LEN:
        raise AmbiguousTarget("input exceeds maximum length")
    value = raw.strip()
    if not value:
        raise AmbiguousTarget("empty input")
    if any(unicodedata.category(ch)[0] in ("C", "Z") for ch in value):
        raise AmbiguousTarget("contains whitespace or control characters")
    return value


def normalize_host(host: str) -> tuple[str | None, IPAddress | None]:
    """Return ``(hostname, None)`` or ``(None, ip)``. Raises ``AmbiguousTarget``."""
    h = host
    if h.startswith("[") or h.endswith("]"):
        if not (h.startswith("[") and h.endswith("]")):
            raise AmbiguousTarget("unbalanced IPv6 brackets")
        h = h[1:-1]
        try:
            ip6 = ipaddress.IPv6Address(h)
        except ValueError as exc:
            raise AmbiguousTarget("invalid bracketed IPv6 literal") from exc
        return None, _check_ip(ip6)
    if not h:
        raise AmbiguousTarget("empty host")
    for bad in ("%", "@", "\\", "/", "*", "?", "#", "[", "]", " "):
        if bad in h:
            raise AmbiguousTarget(f"host contains disallowed character {bad!r}")
    if h.endswith("."):
        h = h[:-1]
    if not h or h.endswith(".") or ".." in h or h.startswith("."):
        raise AmbiguousTarget("empty DNS label")
    try:
        return None, _check_ip(ipaddress.ip_address(h))
    except ValueError:
        pass
    if ":" in h:
        raise AmbiguousTarget("host contains ':' but is not a valid IPv6 address")
    labels = h.split(".")
    if _NUMERIC_LABEL_RE.match(labels[-1]):
        # 127.1, 0x7f000001, 2130706433, 010.0.0.1: parsed differently by different stacks.
        raise AmbiguousTarget("non-canonical numeric host (possible alternate IP encoding)")
    if not h.isascii():
        if any(ch in _IDNA_DEVIATIONS for ch in h):
            raise AmbiguousTarget("hostname contains IDNA deviation characters")
        try:
            ascii_host = h.encode("idna").decode("ascii")
            roundtrip = ascii_host.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise AmbiguousTarget("hostname is not valid IDNA") from exc
        if roundtrip != h.lower():
            raise AmbiguousTarget("hostname changes under IDNA mapping; state it in canonical form")
        h = ascii_host
    h = h.lower()
    if len(h) > 253:
        raise AmbiguousTarget("hostname too long")
    for label in h.split("."):
        if not _LABEL_RE.match(label):
            raise AmbiguousTarget(f"invalid DNS label {label!r}")
        if label.startswith("xn--"):
            try:
                label.encode("ascii").decode("idna")
            except UnicodeError as exc:
                raise AmbiguousTarget(f"invalid punycode label {label!r}") from exc
    return h, None


def _check_ip(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id:
            raise AmbiguousTarget("IPv6 zone identifiers are not supported")
        if ip.ipv4_mapped is not None:
            raise AmbiguousTarget("IPv4-mapped IPv6 address; state the IPv4 address explicitly")
    return ip


# --------------------------------------------------------------------------- ports / paths


def parse_port(text: str) -> int:
    if not text.isdigit() or not text.isascii() or (len(text) > 1 and text[0] == "0"):
        raise AmbiguousTarget(f"invalid port {text!r}")
    port = int(text)
    if not 1 <= port <= 65535:
        raise AmbiguousTarget(f"port out of range: {port}")
    return port


def normalize_path(path: str) -> tuple[str, bool]:
    """Return ``(normalized_path, ambiguous)``.

    Percent-escapes of unreserved characters are decoded, and other escapes are upper-cased.
    Dot segments, empty segments, backslashes, ``;`` parameters and encoded ``/``, ``\\``
    or ``.`` mark the path ambiguous (different servers interpret them differently).
    """
    if not path:
        path = "/"
    if not path.startswith("/"):
        return path, True
    ambiguous = False
    out: list[str] = []
    i = 0
    while i < len(path):
        ch = path[i]
        if ch == "%":
            hexpart = path[i + 1 : i + 3]
            if len(hexpart) != 2 or any(c not in string.hexdigits for c in hexpart):
                return path, True
            decoded = chr(int(hexpart, 16))
            if decoded in "/\\.":
                ambiguous = True
            if decoded in _UNRESERVED and decoded != ".":
                out.append(decoded)
            else:
                out.append("%" + hexpart.upper())
            i += 3
            continue
        if ch in {"\\", ";"} or not ch.isascii() or not ch.isprintable():
            ambiguous = True
        out.append(ch)
        i += 1
    norm = "".join(out)
    segments = norm.split("/")[1:]
    for idx, seg in enumerate(segments):
        if seg in (".", ".."):
            ambiguous = True
        if seg == "" and idx != len(segments) - 1:
            ambiguous = True  # '//' inside the path
    return norm, ambiguous


def path_has_prefix(path: str, prefix: str) -> bool:
    """Segment-boundary prefix match: '/api' matches '/api', '/api/', '/api/x' but not '/apix'."""
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix + "/")


def _canonical_rule_path(path: str) -> str:
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"
    return path


# --------------------------------------------------------------------------- URLs


@dataclass(frozen=True)
class _Url:
    scheme: str
    host: str | None
    ip: IPAddress | None
    port: int | None
    explicit_port: bool
    path: str
    path_ambiguous: bool
    has_query_or_fragment: bool


def _parse_url(value: str) -> _Url:
    scheme, sep, rest = value.partition("://")
    if not sep:
        raise AmbiguousTarget("not a URL")
    scheme_l = scheme.lower()
    if not _SCHEME_RE.match(scheme_l):
        raise AmbiguousTarget("invalid URL scheme")
    cut = len(rest)
    for ch in "/?#":
        pos = rest.find(ch)
        if pos != -1:
            cut = min(cut, pos)
    authority, tail = rest[:cut], rest[cut:]
    if "\\" in authority:
        raise AmbiguousTarget("backslash in URL authority")
    if "@" in authority:
        raise AmbiguousTarget(
            "URL contains userinfo ('@'); credentials and confusables are not accepted"
        )
    host_text, port_text = _split_host_port(authority)
    host, ip = normalize_host(host_text)
    explicit = port_text is not None
    port = parse_port(port_text) if port_text is not None else DEFAULT_PORTS.get(scheme_l)
    path_part = tail
    qf = False
    for ch in "?#":
        pos = path_part.find(ch)
        if pos != -1:
            path_part = path_part[:pos]
            qf = True
    path, amb = normalize_path(path_part or "/")
    return _Url(scheme_l, host, ip, port, explicit, path, amb, qf)


def _split_host_port(authority: str) -> tuple[str, str | None]:
    if not authority:
        raise AmbiguousTarget("empty URL authority")
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            raise AmbiguousTarget("unterminated IPv6 literal")
        host = authority[: end + 1]
        rest = authority[end + 1 :]
        if not rest:
            return host, None
        if not rest.startswith(":"):
            raise AmbiguousTarget("garbage after IPv6 literal")
        return host, rest[1:]
    if authority.count(":") > 1:
        raise AmbiguousTarget("IPv6 literals in URLs must be bracketed")
    if ":" in authority:
        host, port = authority.split(":", 1)
        return host, port
    return authority, None


# --------------------------------------------------------------------------- targets


def parse_target(raw: str, *, asset_id: bool = False) -> Target:
    """Normalize a proposed target. Raises ``AmbiguousTarget`` when it cannot do so safely."""
    if asset_id:
        if len(raw) > MAX_INPUT_LEN or not _ASSET_ID_RE.match(raw):
            raise AmbiguousTarget("asset identifiers must be 1-2048 printable ASCII characters")
        return Target(raw=raw, asset_id=raw)
    value = _check_basic(raw)
    if "://" in value:
        url = _parse_url(value)
        notes = ("query/fragment ignored for scope",) if url.has_query_or_fragment else ()
        return Target(
            raw=raw,
            host=url.host,
            ip=url.ip,
            scheme=url.scheme,
            port=url.port,
            path=url.path,
            path_ambiguous=url.path_ambiguous,
            notes=notes,
        )
    if "/" in value:
        raise AmbiguousTarget("paths require a full URL with scheme; CIDR ranges are not targets")
    # bare IPv6 (no brackets, several colons)
    if value.count(":") > 1 and not value.startswith("["):
        host, ip = normalize_host(value)
        return Target(raw=raw, host=host, ip=ip)
    host_text, port_text = _split_host_port(value)
    host, ip = normalize_host(host_text)
    port = parse_port(port_text) if port_text is not None else None
    return Target(raw=raw, host=host, ip=ip, port=port)


# --------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class NormalizedRule:
    kind: RuleKind
    value_norm: str
    host: str | None = None
    ip: IPAddress | None = None
    network: IPNetwork | None = None
    scheme: str | None = None
    port: int | None = None
    path: str | None = None


def _rule_error(value: str, reason: str) -> ValidationFailed:
    return ValidationFailed(f"unsupported or ambiguous scope rule: {reason}", value=value[:200])


def parse_rule(value: str, kind: RuleKind | None = None) -> NormalizedRule:
    """Parse a human-authored rule value into its canonical form. Raises ``ValidationFailed``."""
    if kind is RuleKind.ASSET_ID:
        if not _ASSET_ID_RE.match(value):
            raise _rule_error(value, "asset ids must be printable ASCII without spaces")
        return NormalizedRule(kind=RuleKind.ASSET_ID, value_norm=value)
    try:
        v = _check_basic(value)
    except AmbiguousTarget as exc:
        raise _rule_error(value, str(exc)) from exc
    detected: RuleKind
    if "://" in v:
        detected = RuleKind.URL_PREFIX
    elif v.startswith("*."):
        detected = RuleKind.DOMAIN_SUFFIX
    elif "/" in v:
        detected = RuleKind.CIDR
    else:
        detected = RuleKind.HOST
    if kind is not None and kind is not detected:
        raise _rule_error(value, f"value looks like {detected.value}, not {kind.value}")
    if "*" in v[2:] or ("*" in v and detected is not RuleKind.DOMAIN_SUFFIX):
        raise _rule_error(value, "wildcards are only supported as a leading '*.' label")
    try:
        if detected is RuleKind.URL_PREFIX:
            url = _parse_url(v)
            if url.has_query_or_fragment:
                raise _rule_error(value, "URL rules cannot contain a query or fragment")
            if url.path_ambiguous:
                raise _rule_error(value, "URL rule path is ambiguous")
            path = _canonical_rule_path(url.path)
            hostpart = url.host if url.host is not None else _ip_text(url.ip)
            port_text = str(url.port) if url.port is not None else "*"
            norm = f"{url.scheme}://{hostpart}:{port_text}{path}"
            return NormalizedRule(
                RuleKind.URL_PREFIX,
                norm,
                host=url.host,
                ip=url.ip,
                scheme=url.scheme,
                port=url.port,
                path=path,
            )
        if detected is RuleKind.DOMAIN_SUFFIX:
            host, ip = normalize_host(v[2:])
            if host is None or ip is not None:
                raise _rule_error(value, "wildcard suffix must be a DNS name")
            if host.count(".") < 1:
                raise _rule_error(
                    value, "wildcard over a single-label suffix (e.g. '*.com') is too broad"
                )
            return NormalizedRule(RuleKind.DOMAIN_SUFFIX, host, host=host)
        if detected is RuleKind.CIDR:
            try:
                net = ipaddress.ip_network(v, strict=True)
            except ValueError as exc:
                raise _rule_error(
                    value, f"invalid CIDR (host bits set or malformed): {exc}"
                ) from exc
            if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped:
                raise _rule_error(value, "IPv4-mapped IPv6 networks are not supported")
            return NormalizedRule(RuleKind.CIDR, str(net), network=net)
        host, ip = normalize_host(v)
        return NormalizedRule(
            RuleKind.HOST, host if host is not None else _ip_text(ip), host=host, ip=ip
        )
    except AmbiguousTarget as exc:
        raise _rule_error(value, str(exc)) from exc


def _ip_text(ip: IPAddress | None) -> str:
    if ip is None:
        raise AmbiguousTarget("missing host")
    return f"[{ip.compressed}]" if ip.version == 6 else ip.compressed


def parse_ports(text: str) -> tuple[PortRange, ...]:
    """Parse '443,8000-8100' into port ranges. Raises ``ValidationFailed``."""
    ranges: list[PortRange] = []
    for raw_part in text.split(","):
        part = raw_part.strip()
        if not part:
            raise ValidationFailed("empty port entry", value=text)
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                start, end = parse_port(a.strip()), parse_port(b.strip())
            else:
                start = end = parse_port(part)
        except AmbiguousTarget as exc:
            raise ValidationFailed(str(exc), value=text) from exc
        if start > end:
            raise ValidationFailed("port range start exceeds end", value=part)
        ranges.append(PortRange(start=start, end=end))
    ranges.sort(key=lambda r: (r.start, r.end))
    return tuple(ranges)


def parse_schemes(text: str) -> tuple[str, ...]:
    out = sorted({s.strip().lower() for s in text.split(",") if s.strip()})
    if not out:
        raise ValidationFailed("empty scheme list")
    for s in out:
        if not _SCHEME_RE.match(s):
            raise ValidationFailed("invalid scheme", value=s)
    return tuple(out)
