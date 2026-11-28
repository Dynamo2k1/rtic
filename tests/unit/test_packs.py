from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from rtic.methodology.packs import (
    ApplicabilitySpec,
    OperationFacts,
    PackSpec,
    builtin_packs,
    evaluate,
    parse_pack,
)


def facts(
    method: str = "GET",
    path: str = "/",
    protocol: str = "http",
    gql: str | None = None,
    params: tuple[tuple[str, str], ...] = (),
) -> OperationFacts:
    return OperationFacts(
        method=method, protocol=protocol, path=path, graphql_operation_type=gql, parameters=params
    )


def spec(rules: list[dict[str, object]], default: str = "unknown") -> ApplicabilitySpec:
    return ApplicabilitySpec.model_validate(
        {"default": {"result": default, "because": "default"}, "rules": rules}
    )


def test_builtin_pack_is_valid() -> None:
    packs = builtin_packs()
    assert "web-api-0.1.0.json" in packs
    pack, canonical, digest = parse_pack(packs["web-api-0.1.0.json"])
    assert pack.maturity == "experimental" and len(pack.controls) == 8
    assert len(digest) == 64 and json.loads(canonical)["pack_id"] == "web-api"


@pytest.mark.parametrize(
    ("rule", "f", "expected"),
    [
        ({"method_in": ["POST"]}, facts("POST"), "applicable"),
        ({"method_in": ["POST"]}, facts("GET"), "unknown"),
        ({"protocol": "graphql"}, facts(protocol="graphql"), "applicable"),
        ({"graphql_operation_type": "mutation"}, facts(gql="mutation"), "applicable"),
        ({"parameter_name_suffix": ["id"]}, facts(params=(("query", "userId"),)), "applicable"),
        ({"parameter_name_suffix": ["id"]}, facts(params=(("query", "user_id"),)), "applicable"),
        ({"parameter_name_suffix": ["id"]}, facts(params=(("query", "paid"),)), "unknown"),
        ({"parameter_name_suffix": ["id"]}, facts(params=(("body_json", "a.b.id"),)), "applicable"),
        ({"path_keyword": ["login"]}, facts(path="/api/login"), "applicable"),
        ({"path_keyword": ["login"]}, facts(path="/api/user-login-history"), "applicable"),
        ({"path_keyword": ["login"]}, facts(path="/api/blogin"), "unknown"),
        ({"path_has_numeric_or_uuid_segment": True}, facts(path="/users/42"), "applicable"),
        (
            {"path_has_numeric_or_uuid_segment": True},
            facts(path="/u/123e4567-e89b-12d3-a456-426614174000"),
            "applicable",
        ),
        ({"has_parameter_location": ["cookie"]}, facts(params=(("cookie", "sid"),)), "applicable"),
        (
            {"all": [{"method_in": ["POST"]}, {"has_parameter_location": ["cookie"]}]},
            facts("POST"),
            "unknown",
        ),
        ({"any": [{"method_in": ["PUT"]}, {"protocol": "graphql"}]}, facts("PUT"), "applicable"),
    ],
)
def test_predicates(rule: dict[str, object], f: OperationFacts, expected: str) -> None:
    result, because = evaluate(spec([{"when": rule, "result": "applicable", "because": "r"}]), f)
    assert result == expected and because


def test_first_matching_rule_wins() -> None:
    s = spec(
        [
            {"when": {"method_in": ["GET"]}, "result": "not_applicable", "because": "first"},
            {"when": {"method_in": ["GET"]}, "result": "applicable", "because": "second"},
        ]
    )
    assert evaluate(s, facts("GET")) == ("not_applicable", "first")


@pytest.mark.parametrize(
    "when",
    [
        {"exec": ["rm"]},
        {"method_in": "POST"},
        {"all": []},
        {"method_in": ["GET"], "protocol": "x"},
        {"path_has_numeric_or_uuid_segment": "yes"},
        {"all": [{"all": [{"all": [{"all": [{"all": [{"all": [{"protocol": "x"}]}]}]}]}]}]},
    ],
)
def test_invalid_predicates_rejected(when: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        spec([{"when": when, "result": "applicable", "because": "x"}])


def test_pack_validation() -> None:
    base = json.loads(builtin_packs()["web-api-0.1.0.json"])
    dup = {**base, "controls": [base["controls"][0], base["controls"][0]]}
    with pytest.raises(ValidationError, match="duplicate"):
        PackSpec.model_validate(dup)
    with pytest.raises(ValidationError):
        PackSpec.model_validate({**base, "schema_version": 2})
    with pytest.raises(ValidationError):
        PackSpec.model_validate({**base, "plugin": "import os"})
