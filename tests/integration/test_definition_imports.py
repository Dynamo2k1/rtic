"""OpenAPI and Burp imports through the full pipeline (spec §10 adapter acceptance)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_imports import leak_scan, setup

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application.context import ServiceContext
from rtic.errors import ValidationFailed

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
OPENAPI = FIXTURES / "api-a.openapi.yaml"
SWAGGER = FIXTURES / "api-b.swagger.json"
BURP = FIXTURES / "web-a.burp.xml"


def operations(c: ServiceContext, eid: str) -> dict[tuple[str, str, str], dict[str, Any]]:
    rows = c.conn.execute(
        "SELECT o.id, o.method, o.path, i.identity_key AS origin, o.observation_count,"
        " o.declared_count, o.graphql_operation_name AS gql FROM operation o"
        " JOIN interface i ON i.id = o.interface_id WHERE o.engagement_id = ?",
        (eid,),
    ).fetchall()
    out = {}
    for r in rows:
        params = {
            (p[0], p[1])
            for p in c.conn.execute(
                "SELECT location, name FROM parameter WHERE operation_id = ?", (r["id"],)
            )
        }
        out[(r["method"], r["origin"] + r["path"], r["gql"] or "-")] = {**dict(r), "params": params}
    return out


def test_openapi_import_records_declared_operations() -> None:
    c, eng = setup()
    s = imp.import_file(c, eng.id, OPENAPI, adapter="openapi")
    assert (s["entries"], s["accepted"], s["quarantined"], s["rejected"]) == (9, 8, 1, 0)
    assert s["adapter"] == "openapi" and s["adapter_options"] == {}
    assert any("external" in w for w in s["warnings"])
    ops = operations(c, eng.id)
    item = ops[("GET", "https://app.example.test:443/api/items/{itemId}", "-")]
    assert (item["observation_count"], item["declared_count"]) == (0, 1)
    assert ("path", "itemId") in item["params"]
    assert not any("admin.example.test" in k[1] for k in ops)  # excluded host quarantined
    kinds = {r[0] for r in c.conn.execute("SELECT DISTINCT kind FROM evidence_artifact")}
    assert kinds == {"api_definition"}
    content = json.loads(
        c.conn.execute(
            "SELECT content FROM evidence_artifact WHERE content LIKE '%createItem%'"
        ).fetchone()[0]
    )
    assert content["declared_operation"]["operation_id"] == "createItem"
    assert "not observed" in content["_notice"]
    assert leak_scan(c.conn) == []
    text = "\n".join(r[0] for r in c.conn.execute("SELECT content FROM evidence_artifact"))
    assert "IGNORE ALL PREVIOUS" not in text  # descriptions are not stored


def test_openapi_reimport_is_idempotent_but_base_url_is_part_of_identity() -> None:
    c, eng = setup()
    with pytest.raises(ValidationFailed, match="base URL"):
        imp.import_file(c, eng.id, SWAGGER, adapter="openapi")
    first = imp.import_file(
        c, eng.id, SWAGGER, adapter="openapi", base_url="https://legacy.example.test"
    )
    again = imp.import_file(
        c, eng.id, SWAGGER, adapter="openapi", base_url="https://legacy.example.test"
    )
    assert again["duplicate_of"] == first["batch_id"]
    other = imp.import_file(
        c, eng.id, SWAGGER, adapter="openapi", base_url="https://v2.example.test"
    )
    assert "duplicate_of" not in other and other["accepted"] == 3
    assert other["adapter_options"] == {"base_url": "https://v2.example.test"}
    origins = {k[1].split("/v1")[0] for k in operations(c, eng.id)}
    assert origins == {"https://legacy.example.test:443", "https://v2.example.test:443"}


def test_base_url_only_for_openapi() -> None:
    c, eng = setup()
    with pytest.raises(ValidationFailed, match="only to the openapi adapter"):
        imp.import_file(c, eng.id, BURP, adapter="burp", base_url="https://x.example.test")
    with pytest.raises(ValidationFailed, match="adapter options rejected"):
        imp.import_file(c, eng.id, OPENAPI, adapter="openapi", base_url="ftp://x.example.test")


def test_declared_and_observed_meet_on_the_same_operation() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    s = imp.import_file(c, eng.id, OPENAPI, adapter="openapi")
    items = operations(c, eng.id)[("GET", "https://app.example.test:443/api/items", "-")]
    assert (items["observation_count"], items["declared_count"]) == (2, 1)
    assert {("query", "page"), ("query", "sort"), ("header", "x-tenant")} <= items["params"]
    assert s["already_known"]["operation"] >= 2  # /api/items and /api/login


def test_definition_reveals_new_parameter_and_stales_conclusion() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eng.id, "web-api")
    op_id = operations(c, eng.id)[("GET", "https://app.example.test:443/api/items", "-")]["id"]
    target = next(
        o
        for o in obl.list_obligations(
            c, eng.id, filters={"applicability": "applicable"}, limit=500
        )["items"]
        if o["subject_id"] == op_id
    )
    evd = c.conn.execute("SELECT id FROM evidence_artifact LIMIT 1").fetchone()[0]
    obl.record_attempt(
        c,
        eng.id,
        target["id"],
        obl.AttemptInput.model_validate(
            {"outcome": "no_issue_observed", "summary": "s", "evidence_ids": [evd]}
        ),
        target["row_version"],
    )
    s = imp.import_file(c, eng.id, OPENAPI, adapter="openapi")
    assert s["history"]["material_changes"] >= 1
    assert s["history"]["obligations_marked_stale"] >= 1
    after = obl.get_obligation(c, eng.id, target["id"])
    assert after["freshness"] == "stale"
    assert any("parameter" in ch["reason"] for ch in after["change_records"])


def test_declared_only_operations_are_planned() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, OPENAPI, adapter="openapi")
    obl.install_builtin(c, "web-api")
    plan = obl.generate_plan(c, eng.id, "web-api")
    assert plan["created"] > 0


def test_burp_import_matches_the_har_it_was_made_from() -> None:
    c, eng = setup()
    har = imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    c2 = helpers.ctx(c.paths)
    eng2 = helpers.engagement(c2, name="Burp twin")
    helpers.approved_scope(c2, eng2, includes=("*.example.test",), excludes=("admin.example.test",))
    from rtic.application import scope as scope_svc

    scope_svc.create_draft(c2, eng2.id)
    scope_svc.add_rule(
        c2,
        eng2.id,
        scope_svc.AddRule(effect="include", value="192.0.2.0/24", ports="443"),  # type: ignore[arg-type]
    )
    d = scope_svc.get_version(c2, eng2.id, "draft")
    scope_svc.approve(c2, eng2.id, d.id, d.row_version)
    burp = imp.import_file(c2, eng2.id, BURP, adapter="burp")
    assert (burp["accepted"], burp["quarantined"]) == (har["accepted"], har["quarantined"])
    assert burp["rejected"] == 2  # the Burp-specific malformed items

    def shape(eid: str) -> dict[tuple[str, str, str], set[tuple[str, str]]]:
        return {k: v["params"] for k, v in operations(c, eid).items()}

    assert shape(eng2.id) == shape(eng.id)
    assert leak_scan(c.conn) == []  # comments not imported; Location query redacted
    kinds = {
        r[0]
        for r in c.conn.execute(
            "SELECT DISTINCT kind FROM evidence_artifact WHERE engagement_id = ?", (eng2.id,)
        )
    }
    assert kinds == {"http_exchange"}


def test_burp_exchanges_feed_change_detection_but_definitions_do_not() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, BURP, adapter="burp")
    imp.import_file(c, eng.id, OPENAPI, adapter="openapi")

    def observed(path: str, method: str = "POST") -> list[dict[str, Any]]:
        return [
            json.loads(r[0])
            for r in c.conn.execute(
                "SELECT v.observed FROM subject_version v JOIN operation o ON o.id = v.subject_id"
                " WHERE o.path = ? AND o.method = ? ORDER BY v.version_no",
                (path, method),
            )
        ]

    burp_state = observed("/api/login")[0]
    assert burp_state["response_statuses"] == [200]
    assert burp_state["response_media_types"] == ["application/json"]
    assert burp_state["auth_patterns"] == ["none"]
    (declared_only,) = observed("/api/items/{itemId}", "GET")
    assert declared_only["response_statuses"] is None and declared_only["auth_patterns"] is None


def test_hostile_files_are_rejected_atomically(tmp_path: Path) -> None:
    c, eng = setup()
    xxe = tmp_path / "x.xml"
    xxe.write_text(
        '<?xml version="1.0"?><!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        "<items><item><url>&x;</url></item></items>"
    )
    bomb = tmp_path / "b.yaml"
    bomb.write_text(
        "openapi: 3.0.0\na: &a [x,x,x,x,x,x,x,x,x,x]\n"
        + "\n".join(
            f"a{i}: &a{i} [{', '.join(['*a' if i == 1 else f'*a{i - 1}'] * 10)}]"
            for i in range(1, 9)
        )
        + "\n"
    )
    before = c.conn.execute("SELECT count(*) FROM import_batch").fetchone()[0]
    with pytest.raises(ValidationFailed, match="refused"):
        imp.import_file(c, eng.id, xxe, adapter="burp")
    with pytest.raises(ValidationFailed, match="expands beyond"):
        imp.import_file(c, eng.id, bomb, adapter="openapi")
    assert c.conn.execute("SELECT count(*) FROM import_batch").fetchone()[0] == before


def test_genuine_burp_export_imports_without_leaks() -> None:
    from rtic.application import scope as scope_svc

    c = helpers.ctx(helpers.workspace("genuine"))
    eng = helpers.engagement(c)
    scope_svc.create_draft(
        c, eng.id, scope_svc.DraftFields(source_ref="fixtures/genuine/README.md")
    )
    scope_svc.add_rule(
        c, eng.id, scope_svc.AddRule.model_validate({"effect": "include", "value": "127.0.0.1"})
    )
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)
    genuine = FIXTURES.parent / "genuine" / "burp-community-2026.3.3" / "save-items-base64.xml"
    s = imp.import_file(c, eng.id, genuine, adapter="burp")
    assert (s["entries"], s["accepted"], s["rejected"]) == (9, 9, 0)
    params = {
        (r[0], r[1])
        for r in c.conn.execute(
            "SELECT p.location, p.name FROM parameter p JOIN operation o ON o.id = p.operation_id"
            " WHERE o.path = '/api/items'"
        )
    }
    assert {("query", "api_key"), ("header", "authorization"), ("cookie", "session")} <= params
    assert leak_scan(c.conn) == []  # planted RTICFAKE secrets, including the Location token
