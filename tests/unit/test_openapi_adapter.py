"""OpenAPI adapter: genuine third-party documents, synthetic fixtures and hostile input."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from rtic.ingestion.base import AdapterError, HttpObservation, RejectedRow
from rtic.ingestion.openapi import OpenApiAdapter

ROOT = Path(__file__).resolve().parents[2] / "fixtures"
OAI = ROOT / "third-party" / "oai-examples"
SYN = ROOT / "synthetic"


def ops(data: bytes, **kw: str) -> list[HttpObservation]:
    out = list(OpenApiAdapter(**kw).parse(data))
    assert all(isinstance(o, HttpObservation) for o in out), out
    return out  # type: ignore[return-value]


def table(observations: list[HttpObservation]) -> dict[tuple[str, str], set[tuple[str, str]]]:
    return {(o.method, o.url): set(o.declared_parameters) for o in observations}


# ---------------------------------------------------------------- genuine OAI example documents


def test_oai_petstore_30() -> None:
    got = table(ops((OAI / "petstore-3.0.yaml").read_bytes()))
    assert got == {
        ("GET", "http://petstore.swagger.io/v1/pets"): {("query", "limit")},
        ("POST", "http://petstore.swagger.io/v1/pets"): {
            ("body_json", "id"),
            ("body_json", "name"),
            ("body_json", "tag"),
        },
        ("GET", "http://petstore.swagger.io/v1/pets/{petId}"): {("path", "petId")},
    }


def test_oai_petstore_expanded_resolves_allof_refs() -> None:
    got = table(ops((OAI / "petstore-expanded-3.0.yaml").read_bytes()))
    assert got[("POST", "https://petstore.swagger.io/v2/pets")] == {
        ("body_json", "name"),
        ("body_json", "tag"),
    }
    assert got[("DELETE", "https://petstore.swagger.io/v2/pets/{id}")] == {("path", "id")}
    assert len(got) == 4


def test_oai_swagger_20() -> None:
    got = ops((OAI / "petstore-with-external-docs-2.0.json").read_bytes())
    assert {(o.method, o.url) for o in got} == {
        ("GET", "http://petstore.swagger.io/api/pets"),
        ("POST", "http://petstore.swagger.io/api/pets"),
        ("GET", "http://petstore.swagger.io/api/pets/{id}"),
        ("DELETE", "http://petstore.swagger.io/api/pets/{id}"),
    }
    post = next(o for o in got if o.method == "POST")
    assert set(post.declared_parameters) == {("body_json", "name"), ("body_json", "tag")}
    assert post.definition is not None and post.definition["format"] == "swagger 2.0"


def test_oai_document_without_servers_needs_a_base_url() -> None:
    data = (OAI / "api-with-examples-3.0.json").read_bytes()
    with pytest.raises(AdapterError, match="base URL"):
        list(OpenApiAdapter().parse(data))
    # The base URL is the API root: relative server URLs (here the default "/") resolve beneath it.
    got = ops(data, base_url="https://docs.example.test/root")
    assert {(o.method, o.url) for o in got} == {
        ("GET", "https://docs.example.test/root/"),
        ("GET", "https://docs.example.test/root/v2"),
    }


def test_oai_webhook_only_document_is_refused_with_reason() -> None:
    with pytest.raises(AdapterError, match=r"no operations .*webhook"):
        list(OpenApiAdapter().parse((OAI / "webhook-example-3.1.yaml").read_bytes()))


# ---------------------------------------------------------------- synthetic fixtures


def test_synthetic_30_fixture() -> None:
    got = ops((SYN / "api-a.openapi.yaml").read_bytes())
    by = {(o.method, o.url): o for o in got}
    base = "https://app.example.test/api"
    items = by[("GET", f"{base}/items")]
    # Path-level $ref parameter, header lowercased, Accept ignored, ApiKey scheme is an input.
    assert set(items.declared_parameters) == {
        ("query", "page"),
        ("query", "sort"),
        ("header", "x-tenant"),
        ("query", "api_key"),
    }
    assert items.evidence_kind == "api_definition" and items.declared
    assert items.definition is not None
    assert items.definition["security"]["alternatives"] == [
        [{"scheme": "Bearer", "type": "http"}],
        [{"scheme": "ApiKey", "type": "apiKey"}],
    ]
    create = by[("POST", f"{base}/items")]
    assert {n for loc, n in create.declared_parameters if loc == "body_json"} == {
        "name",
        "tags",
        "owner",
        "owner.id",
        "owner.email",
    }
    login = by[("POST", f"{base}/login")]
    assert login.definition is not None and login.definition["security"]["allows_anonymous"]
    assert ("query", "api_key") not in login.declared_parameters  # security: [] overrides
    tree = by[("POST", f"{base}/tree")]  # recursive schema terminates
    assert {n for _, n in tree.declared_parameters} >= {"label", "child"}
    settings = by[("POST", f"{base}/settings")]
    assert {("body_form", "display_name"), ("body_form", "csrf_token")} <= set(
        settings.declared_parameters
    )
    assert ("GET", "https://admin.example.test/api/admin/users") in by  # operation-level server
    export = by[("GET", f"{base}/export")]
    assert ("query", "format") not in export.declared_parameters  # external $ref not followed
    assert any("external" in w for o in got for w in o.warnings)
    assert by[("GET", f"{base}/items/{{itemId}}")].definition["parameters"] == [  # type: ignore[index]
        {"in": "path", "name": "itemId", "required": True, "type": "integer"}
    ]


def test_definition_summary_omits_examples_defaults_and_descriptions() -> None:
    for o in ops((SYN / "api-a.openapi.yaml").read_bytes()):
        text = json.dumps(o.definition)
        assert "RTICFAKE" not in text and "rticfake" not in text
        assert "IGNORE ALL PREVIOUS" not in text


def test_swagger_20_relative_host_uses_base_url() -> None:
    data = (SYN / "api-b.swagger.json").read_bytes()
    with pytest.raises(AdapterError, match="base URL"):
        list(OpenApiAdapter().parse(data))
    got = table(ops(data, base_url="https://legacy.example.test"))
    assert got[("PUT", "https://legacy.example.test/v1/items/{id}")] == {
        ("path", "id"),
        ("body_json", "name"),
        ("body_json", "qty"),
        ("header", "x-api-key"),
    }
    assert got[("POST", "https://legacy.example.test/v1/upload")] == {
        ("body_form", "file"),
        ("body_form", "label"),
        ("header", "x-api-key"),
    }


def test_openapi_31_cookie_parameter_and_webhook_warning() -> None:
    (only,) = ops((SYN / "api-c.openapi.yaml").read_bytes())
    assert set(only.declared_parameters) == {("path", "eventId"), ("cookie", "session")}
    assert any("webhook" in w for w in only.warnings)


def test_multiple_servers_and_variables() -> None:
    doc = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "servers": [
            {"url": "https://a.example.test"},
            {"url": "https://{region}.example.test", "variables": {"region": {"default": "eu"}}},
            {"url": "https://{nodefault}.example.test", "variables": {"nodefault": {}}},
        ],
        "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    got = ops(json.dumps(doc).encode())
    assert [o.url for o in got] == ["https://a.example.test/x", "https://eu.example.test/x"]


def test_bad_paths_and_operations_are_rejected_not_dropped() -> None:
    doc = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://a.example.test"}],
        "paths": {
            "no-slash": {"get": {}},
            "/ok": {"get": {"responses": {}}, "post": "not an object"},
            "/list": [],
            "x-ext": {"anything": 1},
        },
    }
    out = list(OpenApiAdapter().parse(json.dumps(doc).encode()))
    reasons = sorted(r.reason for r in out if isinstance(r, RejectedRow))
    assert reasons == [
        "operation is not an object",
        "path item is not an object",
        "path key does not start with '/'",
    ]
    assert [o.url for o in out if isinstance(o, HttpObservation)] == ["https://a.example.test/ok"]
    assert sorted(r.index for r in out) == list(range(4))


def test_base_url_validation() -> None:
    for bad in ("ftp://x.test", "/relative", "https://x.test/?q=1", "https://x.test/#f"):
        with pytest.raises(AdapterError):
            OpenApiAdapter(base_url=bad)


# ---------------------------------------------------------------- hostile input


def test_yaml_alias_expansion_bomb_is_refused() -> None:
    lines = ['a0: &a0 ["x","x","x","x","x","x","x","x","x","x"]']
    for i in range(1, 9):
        prev = f"*a{i - 1}"
        lines.append(f"a{i}: &a{i} [{', '.join([prev] * 10)}]")
    bomb = "openapi: 3.0.0\npaths: {}\n" + "\n".join(lines) + "\n"
    with pytest.raises(AdapterError, match="expands beyond"):
        list(OpenApiAdapter().parse(bomb.encode()))


def test_self_referencing_yaml_alias_is_refused() -> None:
    with pytest.raises(AdapterError, match="nested deeper"):
        list(OpenApiAdapter().parse(b"openapi: 3.0.0\nloop: &a [*a]\n"))


def test_many_plain_aliases_are_fine() -> None:
    body = "\n".join(f"x-k{i}: *a" for i in range(20_000))
    doc = (
        "openapi: 3.0.0\nx-base: &a 1\nservers: [{url: 'https://a.example.test'}]\n"
        f"paths: {{/x: {{get: {{responses: {{}}}}}}}}\n{body}\n"
    )
    assert len(ops(doc.encode())) == 1


@pytest.mark.parametrize(
    "payload",
    [
        "!!python/object/apply:os.system ['echo pwned']",
        "openapi: !!python/name:os.system\n",
        "openapi: 3.0.0\nx: !custom 1\n",
    ],
)
def test_unsafe_yaml_tags_are_refused(payload: str) -> None:
    with pytest.raises(AdapterError, match="not valid YAML"):
        list(OpenApiAdapter().parse(payload.encode()))


def test_deep_nesting_is_refused_not_crashed() -> None:
    deep = "openapi: 3.0.0\nx: " + "[" * 5000 + "]" * 5000 + "\n"
    with pytest.raises(AdapterError):
        list(OpenApiAdapter().parse(deep.encode()))
    deep_json = '{"openapi": "3.0.0", "x": ' + "[" * 100_000 + "]" * 100_000 + "}"
    with pytest.raises(AdapterError):
        list(OpenApiAdapter().parse(deep_json.encode()))


def test_ref_cycles_and_remote_refs_terminate() -> None:
    doc = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://a.example.test"}],
        "paths": {
            "/loop": {"$ref": "#/paths/~1loop"},
            "/remote": {
                "get": {
                    "parameters": [{"$ref": "https://evil.test/params.json#/p"}],
                    "requestBody": {"$ref": "#/components/requestBodies/A"},
                    "responses": {},
                }
            },
        },
        "components": {
            "requestBodies": {
                "A": {"$ref": "#/components/requestBodies/B"},
                "B": {"$ref": "#/components/requestBodies/A"},
            }
        },
    }
    out = list(OpenApiAdapter().parse(json.dumps(doc).encode()))
    assert any(isinstance(r, RejectedRow) for r in out)  # the self-referencing path item
    (remote,) = [o for o in out if isinstance(o, HttpObservation)]
    assert remote.declared_parameters == []
    assert any("external" in w for w in remote.warnings)


def test_yaml_timestamps_and_binary_stay_inert() -> None:
    doc = (
        "openapi: 3.0.0\ninfo: {title: t, version: 2026-11-01}\n"
        "servers: [{url: 'https://a.example.test'}]\n"
        "paths:\n  /x:\n    get:\n      x-when: 2026-11-01T10:00:00Z\n"
        "      x-blob: !!binary aGVsbG8=\n      responses: {}\n"
    )
    (o,) = ops(doc.encode())
    assert o.definition is not None and o.definition["api_version"] == "2026-11-01"


@pytest.mark.parametrize(
    "data",
    [b"", b"\xff\xfe", b"[]", b"just text", b"{}", b'{"openapi": 3}', b'{"swagger": "1.2"}'],
)
def test_not_a_definition(data: bytes) -> None:
    with pytest.raises(AdapterError):
        list(OpenApiAdapter().parse(data))


_json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda kids: (
        st.lists(kids, max_size=4) | st.dictionaries(st.text(max_size=10), kids, max_size=4)
    ),
    max_leaves=40,
)


@given(
    paths=st.dictionaries(
        st.text(max_size=12),
        st.dictionaries(
            st.sampled_from(["get", "post", "parameters", "servers", "$ref"]),
            _json_values,
            max_size=4,
        ),
        max_size=5,
    ),
    extra=_json_values,
)
def test_fuzzed_documents_never_crash(paths: dict[str, object], extra: object) -> None:
    doc = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://a.example.test"}],
        "paths": paths,
        "components": extra,
    }
    try:
        out = list(OpenApiAdapter().parse(json.dumps(doc).encode()))
    except AdapterError:
        return
    for o in out:
        if isinstance(o, HttpObservation):
            assert o.url.startswith("https://a.example.test")
            assert all(
                loc in {"query", "header", "cookie", "path", "body_json", "body_form"}
                for loc, _ in o.declared_parameters
            )


@given(st.binary(max_size=300))
def test_fuzzed_bytes_never_crash(data: bytes) -> None:
    with contextlib.suppress(AdapterError):
        list(OpenApiAdapter(base_url="https://a.example.test").parse(data))


def test_pure_python_yaml_fallback_behaves_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    import yaml

    from rtic.ingestion import openapi

    class PureLoader(yaml.SafeLoader):
        yaml_implicit_resolvers = openapi._Loader.yaml_implicit_resolvers

    fast = table(ops((SYN / "api-a.openapi.yaml").read_bytes()))
    monkeypatch.setattr(openapi, "_Loader", PureLoader)
    assert table(ops((SYN / "api-a.openapi.yaml").read_bytes())) == fast
    with pytest.raises(AdapterError, match="not valid YAML"):
        list(OpenApiAdapter().parse(b"openapi: !!python/name:os.system\n"))
    with pytest.raises(AdapterError, match="nested deeper"):
        list(OpenApiAdapter().parse(b"openapi: 3.0.0\nloop: &a [*a]\n"))
