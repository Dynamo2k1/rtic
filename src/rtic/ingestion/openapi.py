"""OpenAPI 3.0/3.1 and Swagger 2.0 adapter (JSON or YAML).

An API definition declares operations; it does not show that they exist or behave as described.
Each (server, path, method) becomes an ``api_definition`` record whose parameters are *declared*.
The importer counts these apart from observed traffic.

Safety (spec §10):

- YAML is parsed with PyYAML's safe loader (libyaml's C parser when available). No Python objects
  are constructed, custom tags are refused, and timestamps stay text. Aliased nodes are built once
  and shared. The tree is then copied into plain JSON types under a node budget and a depth limit,
  so alias expansion ("billion laughs") and self-referencing aliases fail cleanly instead of
  exhausting memory.
- Only local ``$ref`` values (``#/...``) are resolved, with cycle and depth limits. References to
  other files or URLs are never followed. They are counted and reported as a warning.
- Nothing is fetched. Server URLs are only used to build identities for scope classification.
- Examples, defaults and descriptions are not copied into evidence. Only names, locations, types,
  media types, response codes and security scheme names are kept.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import unquote, urljoin, urlsplit

import yaml

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    AdapterError,
    AdapterInfo,
    HttpObservation,
    ParseResult,
    RejectedRow,
    canonical_sha256,
)

MAX_NODES = 2_000_000
MAX_DEPTH = 200
MAX_REF_HOPS = 64
MAX_SERVERS_PER_OPERATION = 10
MAX_SCHEMA_KEYS = 200
SCHEMA_KEY_DEPTH = 4

_V3_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_V2_METHODS = ("get", "put", "post", "delete", "options", "head", "patch")
# OpenAPI 3: header parameters with these names "SHALL be ignored" (described elsewhere).
_IGNORED_HEADERS = frozenset({"accept", "content-type", "authorization"})
_LOCATIONS = {"query": "query", "header": "header", "path": "path", "cookie": "cookie"}
_TEMPLATE_VAR = re.compile(r"\{([^{}/]+)\}")

INFO = AdapterInfo(
    name="openapi",
    version="1",
    formats=("OpenAPI JSON", "OpenAPI YAML"),
    supported_versions="OpenAPI 3.0.x and 3.1.x; Swagger/OpenAPI 2.0",
    provenance_fields=("openapi|swagger", "info.title", "info.version", "operationId"),
    redaction="names and types only: examples, defaults and descriptions are not stored; text is "
    "scrubbed by the redaction policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} operations "
    f"x servers, {MAX_NODES} parsed nodes, depth {MAX_DEPTH}",
    limitations=(
        "declared operations are not observations: observation counts and response-based change "
        "detection ignore them",
        "only local $ref (#/...) is resolved; external file and URL references are reported and "
        "not followed",
        "path templates (/users/{id}) are separate operations from observed concrete paths "
        "(/users/42); no automatic matching",
        "server variables use their default values; relative servers need --base-url",
        "webhooks and callbacks describe requests the API sends, so they are skipped",
        "request body fields come from schema properties (allOf/oneOf/anyOf merged, depth 4)",
    ),
    observes_exchanges=False,
)


# libyaml's C parser when installed (about 15x faster); the pure-Python SafeLoader otherwise. Both
# use SafeConstructor: plain data only, no Python objects, unknown tags refused.
_BaseLoader: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class _Loader(_BaseLoader):  # type: ignore[misc]  # untyped library
    """Safe loader without implicit timestamp conversion (dates stay text)."""

    yaml_implicit_resolvers: ClassVar[dict[str, list[tuple[str, Any]]]] = {
        first: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


def _load(text: str) -> Any:
    if text.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise AdapterError(f"definition is not valid JSON ({type(exc).__name__})") from exc
    loader: _Loader | None = None
    try:
        loader = _Loader(text)
        return loader.get_single_data()
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise AdapterError(f"definition is not valid YAML{where} ({type(exc).__name__})") from exc
    except RecursionError as exc:
        raise AdapterError("definition is nested too deeply") from exc
    finally:
        if loader is not None:
            loader.dispose()


def _plain(root: Any) -> Any:
    """Copy into JSON types under a node budget. Shared (aliased) nodes count every time."""
    budget = [MAX_NODES]

    def walk(node: Any, depth: int) -> Any:
        budget[0] -= 1
        if budget[0] < 0:
            raise AdapterError(f"definition expands beyond {MAX_NODES} nodes; refused")
        if depth > MAX_DEPTH:
            raise AdapterError(f"definition is nested deeper than {MAX_DEPTH} levels")
        if node is None or isinstance(node, (bool, int, float, str)):
            return node
        if isinstance(node, dict):
            return {str(k): walk(v, depth + 1) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [walk(v, depth + 1) for v in node]
        return str(node)  # binary, set or other scalar YAML types become inert text

    return walk(root, 0)


@dataclass
class _Doc:
    root: dict[str, Any]
    major: int  # 2 or 3
    version_text: str
    external_refs: int = 0
    unresolved_refs: int = 0

    def resolve(self, node: Any) -> Any:
        """Follow local $ref chains. Returns None for external, missing or cyclic references."""
        seen: set[str] = set()
        hops = 0
        while isinstance(node, dict) and isinstance(node.get("$ref"), str):
            ref = node["$ref"]
            if not ref.startswith("#"):
                self.external_refs += 1
                return None
            if ref in seen or hops >= MAX_REF_HOPS:
                self.unresolved_refs += 1
                return None
            seen.add(ref)
            hops += 1
            node = self._pointer(ref)
            if node is None:
                self.unresolved_refs += 1
                return None
        return node

    def _pointer(self, ref: str) -> Any:
        node: Any = self.root
        frag = ref[1:]
        if frag in ("", "/"):
            return node
        if not frag.startswith("/"):
            return None
        for raw in frag[1:].split("/"):
            part = unquote(raw).replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                return None
        return node


def _schema_keys(doc: _Doc, schema: Any) -> list[str]:
    """Property paths of a schema, like the importer's JSON body keys (a.b, items[].id)."""
    out: list[str] = []

    def walk(node: Any, prefix: str, depth: int, active: frozenset[int]) -> None:
        node = doc.resolve(node)
        if not isinstance(node, dict) or depth > SCHEMA_KEY_DEPTH or id(node) in active:
            return
        if len(out) >= MAX_SCHEMA_KEYS:
            return
        active = active | {id(node)}
        for combo in ("allOf", "oneOf", "anyOf"):
            parts = node.get(combo)
            if isinstance(parts, list):
                for part in parts[:50]:
                    walk(part, prefix, depth, active)
        props = node.get("properties")
        if isinstance(props, dict):
            for name, sub in list(props.items())[:MAX_SCHEMA_KEYS]:
                key = f"{prefix}.{name}" if prefix else str(name)
                if key not in out:
                    out.append(key)
                walk(sub, key, depth + 1, active)
        items = node.get("items")
        if isinstance(items, dict):
            walk(items, f"{prefix}[]" if prefix else "[]", depth + 1, active)

    walk(schema, "", 0, frozenset())
    return out[:MAX_SCHEMA_KEYS]


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 200) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


class OpenApiAdapter:
    info = INFO

    def __init__(self, base_url: str | None = None, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        if base_url is not None:
            split = urlsplit(base_url)
            if split.scheme not in ("http", "https") or not split.netloc:
                raise AdapterError("base URL must be an absolute http(s) URL")
            if split.query or split.fragment:
                raise AdapterError("base URL must not contain a query or fragment")
        self.base_url = base_url
        self.max_entries = max_entries

    # ------------------------------------------------------------------ document

    def parse(self, data: bytes) -> Iterator[ParseResult]:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise AdapterError("definition is not valid UTF-8") from exc
        root = _plain(_load(text))
        if not isinstance(root, dict):
            raise AdapterError("definition must be a JSON or YAML object")
        doc = self._doc(root)
        paths = root.get("paths")
        if paths is None:
            paths = {}
        if not isinstance(paths, dict):
            raise AdapterError("'paths' must be an object")
        results: list[ParseResult] = []
        no_server = 0
        methods = _V3_METHODS if doc.major == 3 else _V2_METHODS
        for path, raw_item in paths.items():
            if path.startswith("x-"):
                continue
            item = doc.resolve(raw_item)
            if not path.startswith("/"):
                results.append(RejectedRow(len(results), "path key does not start with '/'"))
                continue
            if not isinstance(item, dict):
                results.append(RejectedRow(len(results), "path item is not an object"))
                continue
            for method in methods:
                if method not in item:
                    continue
                op = doc.resolve(item[method])
                if not isinstance(op, dict):
                    results.append(RejectedRow(len(results), "operation is not an object"))
                    continue
                servers = self._servers(doc, op, item)
                if not servers:
                    no_server += 1
                    results.append(
                        RejectedRow(len(results), "operation has no absolute server URL")
                    )
                    continue
                for server in servers:
                    results.append(
                        self._observation(doc, len(results), path, method, item, op, server)
                    )
                if len(results) > self.max_entries:
                    raise AdapterError(f"definition exceeds {self.max_entries} entries")
        if no_server and no_server == len(results):
            raise AdapterError(
                "definition has no absolute server URL; pass a base URL (--base-url https://host)"
            )
        warnings = self._doc_warnings(root)
        if not results:
            raise AdapterError(
                "definition declares no operations" + (f" ({warnings[0]})" if warnings else "")
            )
        for item_result in results:
            if warnings and isinstance(item_result, HttpObservation):
                item_result.warnings.extend(warnings)
                warnings = []
        yield from results

    def _doc(self, root: dict[str, Any]) -> _Doc:
        v3 = root.get("openapi")
        v2 = root.get("swagger")
        if isinstance(v3, str) and re.match(r"^3\.\d+(\.\d+)?", v3):
            return _Doc(root, 3, v3[:20])
        if isinstance(v2, str) and v2.strip() == "2.0":
            return _Doc(root, 2, "2.0")
        raise AdapterError("not an OpenAPI 3.x or Swagger 2.0 document ('openapi'/'swagger')")

    @staticmethod
    def _doc_warnings(root: dict[str, Any]) -> list[str]:
        out: list[str] = []
        hooks = root.get("webhooks")
        if isinstance(hooks, dict) and hooks:
            out.append(f"{len(hooks)} webhook(s) skipped: they describe requests the API sends")
        return out

    # ------------------------------------------------------------------ servers

    def _servers(self, doc: _Doc, op: dict[str, Any], item: dict[str, Any]) -> list[str]:
        if doc.major == 2:
            raw = self._v2_servers(doc.root)
        else:
            raw = []
            for holder in (op, item, doc.root):
                listed = holder.get("servers")
                if isinstance(listed, list) and listed:
                    raw = [self._v3_server(s) for s in listed[:MAX_SERVERS_PER_OPERATION]]
                    break
            if not raw:
                raw = ["/"]  # the specification default
        out: list[str] = []
        for url in raw:
            if url is None:
                continue
            absolute = self._absolute(url)
            if absolute is not None and absolute not in out:
                out.append(absolute)
        return out

    @staticmethod
    def _v3_server(server: Any) -> str | None:
        if not isinstance(server, dict) or not isinstance(server.get("url"), str):
            return None
        url: str = server["url"]
        variables = server.get("variables")
        if isinstance(variables, dict):
            for name, spec in variables.items():
                default = spec.get("default") if isinstance(spec, dict) else None
                if isinstance(default, (str, int)):
                    url = url.replace("{" + name + "}", str(default))
        return None if _TEMPLATE_VAR.search(url) else url

    @staticmethod
    def _v2_servers(root: dict[str, Any]) -> list[str | None]:
        raw_host, raw_base = root.get("host"), root.get("basePath")
        host = raw_host if isinstance(raw_host, str) and raw_host else None
        base = raw_base if isinstance(raw_base, str) else "/"
        if not base.startswith("/"):
            base = "/" + base
        schemes = [s for s in root.get("schemes") or [] if s in ("http", "https")]
        if host is None:
            return [base]
        if not schemes:
            return [f"//{host}{base}"]  # scheme-relative: resolved against the base URL
        return [f"{s}://{host}{base}" for s in schemes]

    def _absolute(self, url: str) -> str | None:
        url = url.strip()
        split = urlsplit(url)
        if split.scheme in ("http", "https") and split.netloc:
            return url.split("#", 1)[0].split("?", 1)[0]
        if split.scheme or self.base_url is None:
            return None
        base = self.base_url if self.base_url.endswith("/") else self.base_url + "/"
        joined = urljoin(base, url.lstrip("/") if not url.startswith("//") else url)
        split = urlsplit(joined)
        if split.scheme in ("http", "https") and split.netloc:
            return joined.split("#", 1)[0].split("?", 1)[0]
        return None

    # ------------------------------------------------------------------ operations

    def _observation(
        self,
        doc: _Doc,
        index: int,
        path: str,
        method: str,
        item: dict[str, Any],
        op: dict[str, Any],
        server: str,
    ) -> HttpObservation:
        url = server.rstrip("/") + path
        sha, size = canonical_sha256({"path": path, "method": method, "operation": op})
        op_id = _text(op.get("operationId"), 128)
        obs = HttpObservation(
            index=index,
            source_key=f"openapi:{method.upper()} {path[:200]} @{server[:120]}",
            original_sha256=sha,
            original_size=size,
            method=method.upper(),
            url=url,
            evidence_kind="api_definition",
        )
        params, param_summary = self._parameters(doc, item, op)
        body_params, request_media = self._request_body(doc, op, item)
        declared = params + [p for p in body_params if p not in params]
        declared += [p for p in self._security_params(doc, op) if p not in declared]
        obs.declared_parameters = declared
        obs.request_media_type = request_media[0] if request_media else None
        responses = _obj(op.get("responses"))
        codes = [str(c)[:10] for c in list(responses)[:100] if not str(c).startswith("x-")]
        response_media: list[str] = []
        if doc.major == 3:
            for resp in list(responses.values())[:100]:
                content = _obj(doc.resolve(resp)).get("content")
                if isinstance(content, dict):
                    response_media += [m[:100] for m in content if m[:100] not in response_media]
        else:
            produces = op.get("produces", doc.root.get("produces"))
            if isinstance(produces, list):
                response_media = [str(m)[:100] for m in produces[:20]]
        info = _obj(doc.root.get("info"))
        obs.definition = {
            "format": ("openapi " if doc.major == 3 else "swagger ") + doc.version_text,
            "api_title": _text(info.get("title")),
            "api_version": _text(info.get("version"), 64),
            "operation_id": op_id,
            "summary": _text(op.get("summary")),
            "tags": [t[:64] for t in op.get("tags") or [] if isinstance(t, str)][:20],
            "deprecated": op.get("deprecated") is True,
            "server": server,
            "path_template": path,
            "method": method.upper(),
            "parameters": param_summary,
            "request_body_fields": [n for loc, n in body_params if loc.startswith("body_")],
            "request_media_types": request_media,
            "response_codes": codes,
            "response_media_types": response_media[:20],
            "security": self._security_summary(doc, op),
        }
        if doc.external_refs or doc.unresolved_refs:
            obs.warnings.append(
                f"{doc.external_refs} external and {doc.unresolved_refs} unresolvable $ref(s) "
                "so far were not followed; affected details are missing"
            )
            doc.external_refs = doc.unresolved_refs = 0
        return obs

    def _parameters(
        self, doc: _Doc, item: dict[str, Any], op: dict[str, Any]
    ) -> tuple[list[tuple[str, str]], list[dict[str, Any]]]:
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for holder in (item, op):  # operation-level parameters override path-level ones
            listed = holder.get("parameters")
            if not isinstance(listed, list):
                continue
            for raw in listed[:500]:
                p = doc.resolve(raw)
                if not isinstance(p, dict):
                    continue
                name, where = p.get("name"), p.get("in")
                if isinstance(name, str) and name and isinstance(where, str):
                    merged[(where, name)] = p
        out: list[tuple[str, str]] = []
        summary: list[dict[str, Any]] = []
        for (where, name), p in merged.items():
            if where == "body":  # Swagger 2.0 body parameter: its schema describes the body
                continue
            location = "body_form" if where == "formData" else _LOCATIONS.get(where)
            if location is None:
                continue
            clean = name.strip()[:512]
            if location == "header":
                clean = clean.lower()
                if clean in _IGNORED_HEADERS:
                    continue
            if not clean or (location, clean) in out:
                continue
            out.append((location, clean))
            schema = doc.resolve(p.get("schema")) if doc.major == 3 else p
            typ = schema.get("type") if isinstance(schema, dict) else None
            summary.append(
                {
                    "in": location,
                    "name": clean,
                    "required": p.get("required") is True or location == "path",
                    "type": typ if isinstance(typ, str) else None,
                }
            )
        return out, summary

    def _request_body(
        self, doc: _Doc, op: dict[str, Any], item: dict[str, Any]
    ) -> tuple[list[tuple[str, str]], list[str]]:
        params: list[tuple[str, str]] = []
        media: list[str] = []
        if doc.major == 2:
            consumes = op.get("consumes", doc.root.get("consumes"))
            media = [str(m)[:100] for m in consumes[:20]] if isinstance(consumes, list) else []
            for holder in (item, op):
                for raw in holder.get("parameters") or []:
                    p = doc.resolve(raw)
                    if isinstance(p, dict) and p.get("in") == "body":
                        params += [("body_json", k) for k in _schema_keys(doc, p.get("schema"))]
            return params, media
        body = doc.resolve(op.get("requestBody"))
        content = body.get("content") if isinstance(body, dict) else None
        if not isinstance(content, dict):
            return params, media
        for mt, spec in list(content.items())[:20]:
            media.append(mt[:100])
            schema = spec.get("schema") if isinstance(spec, dict) else None
            low = mt.lower()
            if "json" in low:
                loc = "body_json"
                keys = _schema_keys(doc, schema)
            elif "x-www-form-urlencoded" in low or "multipart/form-data" in low:
                loc = "body_form"
                keys = [k for k in _schema_keys(doc, schema) if "." not in k and "[" not in k]
            else:
                continue
            params += [(loc, k) for k in keys if (loc, k) not in params]
        return params, media

    @staticmethod
    def _requirements(doc: _Doc, op: dict[str, Any]) -> list[Any] | None:
        reqs = op.get("security", doc.root.get("security"))
        return reqs if isinstance(reqs, list) else None

    def _schemes(self, doc: _Doc) -> dict[str, Any]:
        if doc.major == 2:
            schemes = doc.root.get("securityDefinitions")
        else:
            comps = doc.root.get("components")
            schemes = comps.get("securitySchemes") if isinstance(comps, dict) else None
        return schemes if isinstance(schemes, dict) else {}

    def _security_params(self, doc: _Doc, op: dict[str, Any]) -> list[tuple[str, str]]:
        """API keys are real, named inputs. Other schemes carry no parameter name."""
        out: list[tuple[str, str]] = []
        schemes = self._schemes(doc)
        for req in self._requirements(doc, op) or []:
            if not isinstance(req, dict):
                continue
            for scheme_name in req:
                scheme = doc.resolve(schemes.get(scheme_name))
                if not isinstance(scheme, dict) or scheme.get("type") != "apiKey":
                    continue
                name, where = scheme.get("name"), scheme.get("in")
                if isinstance(name, str) and where in ("query", "header", "cookie"):
                    clean = name.strip().lower() if where == "header" else name.strip()
                    if clean and (where, clean) not in out:
                        out.append((where, clean[:512]))
        return out

    def _security_summary(self, doc: _Doc, op: dict[str, Any]) -> dict[str, Any]:
        reqs = self._requirements(doc, op)
        if reqs is None:
            return {"declared": False, "alternatives": []}
        schemes = self._schemes(doc)
        alternatives = []
        for req in reqs[:20]:
            if not isinstance(req, dict):
                continue
            alt = []
            for scheme_name in list(req)[:10]:
                scheme = doc.resolve(schemes.get(scheme_name))
                typ = scheme.get("type") if isinstance(scheme, dict) else None
                alt.append(
                    {"scheme": scheme_name[:64], "type": typ if isinstance(typ, str) else None}
                )
            alternatives.append(alt)
        # [] or [{}] declares that no authentication is required.
        return {
            "declared": True,
            "alternatives": alternatives,
            "allows_anonymous": not reqs or any(a == [] for a in alternatives),
        }
