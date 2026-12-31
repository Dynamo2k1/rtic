"""Adapter contract (spec §10).

An adapter is a pure parser. It receives the bytes of an operator-selected local file and returns
normalized observations or explicit rejections. It never fetches URLs, follows links, executes
content or touches the database. Redaction, scope classification and persistence happen in
``rtic.application.imports``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urljoin

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 200_000
MAX_BODY_CHARS = 1_000_000  # bodies above this are hashed but not parsed
_GRAPHQL_HEAD = re.compile(
    r"^\s*(?:#[^\n]*\n\s*)*(query|mutation|subscription)\b\s*([_A-Za-z][_0-9A-Za-z]*)?"
)
_GRAPHQL_SHORTHAND = re.compile(r"^\s*(?:#[^\n]*\n\s*)*\{")


@dataclass(frozen=True)
class AdapterInfo:
    name: str
    version: str
    formats: tuple[str, ...]
    supported_versions: str
    provenance_fields: tuple[str, ...]
    redaction: str
    limits: str
    limitations: tuple[str, ...]
    # True when entries are real request/response exchanges (headers, status, media types), so
    # change detection may compare authentication patterns and response types between imports.
    observes_exchanges: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in self.__dict__.items()}


@dataclass(frozen=True)
class GraphQLOp:
    operation_type: str | None  # query | mutation | subscription | None (unknown)
    operation_name: str | None  # None = unknown; never invented
    variable_names: tuple[str, ...] = ()


@dataclass
class HttpObservation:
    index: int
    source_key: str
    original_sha256: str
    original_size: int
    method: str
    url: str
    observed_at: str | None = None
    request_headers: list[tuple[str, str]] = field(default_factory=list)
    request_body: str | None = None
    request_media_type: str | None = None
    response_status: int | None = None
    response_headers: list[tuple[str, str]] = field(default_factory=list)
    response_media_type: str | None = None
    response_body_size: int | None = None
    response_body_sha256: str | None = None
    redirect_url: str | None = None
    graphql: tuple[GraphQLOp, ...] = ()
    warnings: list[str] = field(default_factory=list)
    # "http_exchange" (observed traffic), "inventory_row" (a listing from another tool) or
    # "api_definition" (declared in an API definition; never counted as an observation).
    evidence_kind: str = "http_exchange"
    # Parameters stated by the source rather than inferred from a request: (location, name), where
    # location is one of PARAMETER_LOCATIONS.
    declared_parameters: list[tuple[str, str]] = field(default_factory=list)
    # For api_definition: a minimized, JSON-safe summary (names and types only, never examples or
    # defaults). Redacted again before it is stored.
    definition: dict[str, Any] | None = None
    # What the reporting tool concluded about the answer (title, technologies). Adapters fill it
    # from an allowlist; every text is redacted again before it is stored.
    tool_report: dict[str, Any] = field(default_factory=dict)

    @property
    def declared(self) -> bool:
        return self.evidence_kind == "api_definition"


@dataclass
class ServiceObservation:
    """One open network service reported by a scanner (for example nmap)."""

    index: int
    source_key: str
    original_sha256: str
    original_size: int
    host: str  # the name the scan targeted (user-supplied hostname) or the IP address
    addresses: tuple[str, ...]
    hostnames: tuple[str, ...]
    transport: str  # tcp | udp | sctp
    port: int
    state: str
    service_name: str | None = None  # None = the scanner could not identify it
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    tls: bool = False
    cpes: tuple[str, ...] = ()
    observed_at: str | None = None
    scanner: str = ""
    # The tool saw an open port and says little about the service. Such an observation never
    # replaces what a service scan identified.
    port_only: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class HostObservation:
    """One host name listed by a discovery tool. It says that a name was found, not that anything
    answers there."""

    index: int
    source_key: str
    original_sha256: str
    original_size: int
    host: str
    tool: str
    addresses: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    observed_at: str | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class EntityObservation:
    """One directory object (Active Directory) or cloud resource reported by a collector.

    ``attributes`` holds the facts control applicability may use: booleans, or None when the
    collector did not report the fact (never guessed). ``detail`` is the minimized description
    stored as evidence; adapters build it from an allowlist, so unlisted properties never reach it.
    """

    index: int
    source_key: str
    original_sha256: str
    original_size: int
    kind: str  # directory_object | cloud_resource
    object_type: str  # e.g. user, computer, group, domain
    object_id: str  # stable within the namespace (SID, GUID, resource UID)
    name: str
    asset_kind: str  # host | ad_domain | cloud_account: the asset scope is decided on
    asset_key: str  # its identity (host name, domain DNS name, provider:account)
    attributes: dict[str, bool | None]
    detail: dict[str, Any]
    parent_asset: tuple[str, str] | None = None  # e.g. a computer's host sits in its domain
    observed_at: str | None = None
    collector: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass
class CloudCheck:
    """One verdict of a cloud posture tool about one resource. ``fail`` becomes a scanner result;
    ``pass`` and ``manual`` are evidence only."""

    index: int
    source_key: str  # the same check on the same resource has the same key in every scan
    original_sha256: str
    original_size: int
    tool: str
    provider: str
    account: str
    region: str
    area: str  # account | storage | database | network | compute | keys | cluster
    service: str
    resource: str
    resource_type: str
    check_id: str
    title: str
    verdict: str  # pass | fail | manual
    muted: bool
    severity: str | None
    message: str
    risk: str
    remediation: str
    compliance: tuple[str, ...]
    observed_at: str | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class ScannerResult:
    """One problem reported by a scanner. It is a claim by a tool, never a finding.

    ``withheld`` are values the scanner extracted. They are often the secret itself, so only their
    number and keyed fingerprints are stored."""

    index: int
    source_key: str
    original_sha256: str
    original_size: int
    tool: str
    recipe: str  # names the rule that decides when two rows are the same result
    rule_id: str
    title: str
    target: str  # URL, host or host:port as reported
    matcher: str = ""
    severity: str | None = None  # None = the tool did not rate it
    cvss_vector: str | None = None
    cwe_id: str | None = None
    cve_ids: tuple[str, ...] = ()
    description: str = ""
    remediation: str = ""
    fuzzed_parameter: str = ""
    withheld: tuple[str, ...] = ()
    detail: dict[str, Any] = field(default_factory=dict)  # allowlisted by the adapter
    observed_at: str | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RejectedRow:
    index: int
    reason: str  # safe, fixed-vocabulary text; never echoes raw content


Observation = (
    HttpObservation
    | ServiceObservation
    | HostObservation
    | EntityObservation
    | CloudCheck
    | ScannerResult
)
ParseResult = Observation | RejectedRow


class Adapter(Protocol):
    info: AdapterInfo

    def parse(self, data: bytes) -> Iterator[ParseResult]: ...


class AdapterError(ValueError):
    """The whole file is unusable (wrong format, too large, malformed)."""


def canonical_sha256(obj: Any) -> tuple[str, int]:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8", "surrogatepass"
    )
    return hashlib.sha256(blob).hexdigest(), len(blob)


def json_rows(data: bytes) -> Iterator[Any]:
    """Rows of a JSON array or of JSON Lines. A line that is not JSON becomes None."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AdapterError("file is not UTF-8 text") from exc
    if text.lstrip().startswith("["):
        try:
            rows = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            rows = None
        if isinstance(rows, list):
            yield from rows
            return
    for line in text.split("\n"):
        if line.strip():
            try:
                yield json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                yield None


def first_text(row: dict[str, Any], *keys: str) -> str:
    """The first of these keys that holds text. Tools renamed keys between versions."""
    for k in keys:
        v = row.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def text_list(value: Any) -> list[str]:
    """Tools write a list, null or (in old versions) one comma-separated string."""
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list):
        return []
    return [v.strip() for v in value[:50] if isinstance(v, str) and v.strip()]


def whole_number(value: Any, low: int, high: int) -> int | None:
    ok = isinstance(value, int) and not isinstance(value, bool) and low <= value <= high
    return value if ok else None


def absolute_redirect(url: str, location: str) -> str | None:
    try:
        return urljoin(url, location) if location else None
    except ValueError:
        return None


NO_ROWS = "file has no results: the tool found nothing or did not finish (nothing imported)"
WRONG_FILE = "no row looks like output of this tool (nothing imported)"


PARAMETER_LOCATIONS = frozenset(
    {"query", "header", "cookie", "path", "body_json", "body_form", "graphql_variable"}
)
EVIDENCE_KINDS = frozenset({"http_exchange", "inventory_row", "api_definition"})

_METHOD_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,31}$")


def valid_method(method: object) -> str | None:
    if not isinstance(method, str):
        return None
    m = method.strip().upper()
    return m if _METHOD_RE.match(m) else None


def detect_graphql(
    path: str, query_pairs: list[tuple[str, str]], body: str | None, media_type: str | None
) -> tuple[GraphQLOp, ...]:
    """Identify GraphQL operations from request data only. Unknown stays unknown."""
    docs: list[dict[str, Any]] = []
    if body and len(body) <= MAX_BODY_CHARS:
        mt = (media_type or "").lower()
        if "json" in mt or body.lstrip()[:1] in ("{", "["):
            try:
                parsed = json.loads(body)
            except (json.JSONDecodeError, RecursionError):
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("query"), str):
                docs.append(parsed)
            elif (
                isinstance(parsed, list)
                and parsed
                and all(isinstance(p, dict) and isinstance(p.get("query"), str) for p in parsed)
            ):
                docs.extend(parsed[:100])
        elif "graphql" in mt:
            docs.append({"query": body})
    if not docs:
        q = dict(query_pairs)
        if "query" in q and (
            "graphql" in path.lower()
            or _GRAPHQL_HEAD.match(q["query"])
            or _GRAPHQL_SHORTHAND.match(q["query"])
        ):
            docs.append({"query": q["query"], "operationName": q.get("operationName")})
    ops: list[GraphQLOp] = []
    for d in docs:
        text = str(d.get("query", ""))
        head = _GRAPHQL_HEAD.match(text)
        if head:
            op_type: str | None = head.group(1)
            parsed_name = head.group(2)
        elif _GRAPHQL_SHORTHAND.match(text):
            op_type, parsed_name = "query", None
        else:
            op_type, parsed_name = None, None
        declared = d.get("operationName")
        name = declared if isinstance(declared, str) and declared else parsed_name
        if name is not None and not re.match(r"^[_A-Za-z][_0-9A-Za-z]{0,127}$", name):
            name = None
        variables = d.get("variables")
        var_names = (
            tuple(sorted(str(k)[:128] for k in variables)[:200])
            if isinstance(variables, dict)
            else ()
        )
        ops.append(GraphQLOp(op_type, name, var_names))
    return tuple(ops)
