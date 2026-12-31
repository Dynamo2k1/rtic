"""MCP setup mode (rtic mcp serve --allow-setup): an agent prepares an engagement end to end,
while approval, review and export stay human-only."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mcp import Client
from test_mcp import error, payload, run, session

import helpers
from rtic.application import engagements as eng_svc
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.application import scope as scope_svc
from rtic.domain.enums import Permission
from rtic.errors import PermissionDenied, ValidationFailed
from rtic.interfaces.mcp.server import RticMCP

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SETUP_TOOLS = {
    "create_program",
    "create_engagement",
    "draft_scope",
    "import_file",
    "install_pack",
    "generate_plan",
}


def tools(server: RticMCP) -> set[str]:
    async def go() -> Any:
        async with Client(server.server) as client:
            return await client.list_tools()

    return {t.name for t in run(go()).tools}


def test_setup_tools_exist_only_when_the_operator_allows_them() -> None:
    paths = helpers.workspace()
    plain = tools(RticMCP(paths, "agent:claude-code"))
    assert not plain & SETUP_TOOLS
    setup = RticMCP(paths, "agent:claude-code", allow_setup=True, operator="human:alice")
    assert tools(setup) == plain | SETUP_TOOLS
    assert "--allow-setup" in setup.server.instructions  # type: ignore[operator]


def test_agent_prepares_an_engagement_and_the_operator_approves() -> None:
    paths = helpers.workspace()
    server = _setup_server(paths, import_roots=(FIXTURES,))
    [prog, eng] = [
        payload(r)["result"]
        for r in run(
            session(
                server,
                [
                    ("create_program", {"name": "Client X"}),
                    (
                        "create_engagement",
                        {
                            "program": "Client X",
                            "name": "Directory review",
                            "objective": "Assess the AD",
                            "owner": "alice",
                            "authorization_ref": "SOW-42",
                        },
                    ),
                ],
            )
        )
    ]
    eid = eng["id"]
    assert prog["name"] == "Client X"
    rules = [
        {"effect": "include", "value": "testlab.local"},
        {"effect": "include", "value": "*.testlab.local"},
        {"effect": "exclude", "value": "primary.testlab.local"},
    ]
    [drafted, early_import] = run(
        session(
            server,
            [
                ("draft_scope", {"engagement_id": eid, "rules": rules, "source_ref": "SOW-42"}),
                (
                    "import_file",
                    {
                        "engagement_id": eid,
                        "path": str(FIXTURES / "synthetic" / "ad-corp.users.json"),
                        "format": "sharphound",
                    },
                ),
            ],
        )
    )
    d = payload(drafted)["result"]
    assert d["rules_added"] == 3
    # The command must work as printed: approval is bound to the exact draft that was reviewed.
    assert (
        f"rtic scope approve {eid} --version {d['draft']['id']}"
        f" --expected-version {d['draft']['row_version']}" in d["next_step"]
    )
    assert "approved scope" in error(early_import)["message"]  # nothing before approval

    # The agent can never approve, even with setup rights.
    agent = helpers.ctx(paths, "agent:claude-code", grants=frozenset({Permission.SETUP}))
    draft = scope_svc.get_version(agent, eid, "draft")
    with pytest.raises(PermissionDenied):
        scope_svc.approve(agent, eid, draft.id, draft.row_version)
    # The launching operator was designated approver and approves as a human.
    alice = helpers.ctx(paths, "human:alice")
    scope_svc.approve(alice, eid, draft.id, draft.row_version)

    results = run(
        session(
            server,
            [
                (
                    "import_file",
                    {
                        "engagement_id": eid,
                        "path": str(FIXTURES / "third-party/bloodhound-ce/v6/users.json"),
                        "format": "sharphound",
                    },
                ),
                ("install_pack", {"name": "active-directory"}),
                ("generate_plan", {"engagement_id": eid, "pack": "active-directory"}),
            ],
        )
    )
    imported, _, planned = (payload(r) for r in results)
    assert imported["untrusted_content"] and imported["result"]["accepted"] == 17
    assert planned["result"]["created"] == 17 * 11

    # Conclusions stay human: an agent with setup rights still cannot record or review directly.
    o = obl.list_obligations(agent, eid, limit=1)["items"][0]
    with pytest.raises(PermissionDenied):
        obl.set_applicability(agent, eid, o["id"], "not_applicable", "x", o["row_version"])


def test_grants_are_limited_to_setup_and_import() -> None:
    paths = helpers.workspace()
    with pytest.raises(ValidationFailed):
        helpers.ctx(paths, "agent:x", grants=frozenset({Permission.APPROVE_SCOPE}))
    with pytest.raises(ValidationFailed):
        helpers.ctx(paths, "agent:x", grants=frozenset(), operator="agent:y")
    # Grants never apply to a human context (humans already hold every permission).
    human = helpers.ctx(paths, "human:bob", grants=frozenset({Permission.SETUP}))
    assert human.grants == frozenset()


def test_agent_proposes_an_obligation_for_a_directory_object() -> None:
    paths = helpers.workspace()
    alice = helpers.ctx(paths, "human:alice")
    eng = helpers.engagement(alice, name="Directory review")
    helpers.approved_scope(alice, eng, includes=("corp.example.test", "*.corp.example.test"))
    imp.import_file(
        alice, eng.id, FIXTURES / "synthetic" / "ad-corp.users.json", adapter="sharphound"
    )
    obl.install_builtin(alice, "active-directory")
    ent = alice.conn.execute("SELECT id FROM entity ORDER BY id LIMIT 1").fetchone()[0]
    args = {
        "engagement_id": eng.id,
        "control_id": "AD-PRIVILEGED-ACCOUNTS",
        "rationale": "tier-0 account",
    }
    [ok, missing] = run(
        session(
            RticMCP(paths, "agent:claude-code"),
            [
                ("propose_obligation", {**args, "subject_id": ent}),
                ("propose_obligation", args),
            ],
        )
    )
    assert payload(ok)["result"]["subject_id"] == ent
    assert "subject_id" in error(missing)["message"]


def _setup_server(paths: Any, **kw: Any) -> RticMCP:
    return RticMCP(paths, "agent:claude-code", allow_setup=True, operator="human:alice", **kw)


def test_draft_scope_applies_fields_to_an_existing_draft() -> None:
    paths = helpers.workspace()
    alice = helpers.ctx(paths, "human:alice")
    eid = helpers.engagement(alice).id
    scope_svc.create_draft(alice, eid)
    rules = [{"effect": "include", "value": "app.example.test"}]
    args = {
        "engagement_id": eid,
        "rules": rules,
        "expires_at": "2099-01-31",
        "source_ref": "SOW-9",
        "notes": "two weeks only",
    }
    [r] = run(session(_setup_server(paths), [("draft_scope", args)]))
    d = payload(r)["result"]
    assert d["created_draft"] is False
    saved = scope_svc.get_version(alice, eid, "draft")
    assert (saved.expires_at or "").startswith("2099-01-31")
    assert (saved.source_ref, saved.notes) == ("SOW-9", "two weeks only")


def test_failed_draft_scope_changes_nothing() -> None:
    paths = helpers.workspace()
    alice = helpers.ctx(paths, "human:alice")
    eid = helpers.engagement(alice).id
    good = {"effect": "include", "value": "app.example.test"}
    bad_value = {"effect": "exclude", "value": "http://["}
    server = _setup_server(paths)
    # The exclusion is invalid: the include before it must not survive on its own.
    for rules in ([good, bad_value], [good, good]):
        [r] = run(session(server, [("draft_scope", {"engagement_id": eid, "rules": rules})]))
        error(r)
        assert scope_svc.list_versions(alice, eid) == []


def test_import_is_limited_to_the_operators_import_folders(tmp_path: Path) -> None:
    paths = helpers.workspace()
    alice = helpers.ctx(paths, "human:alice")
    eng = helpers.engagement(alice)
    helpers.approved_scope(alice, eng, includes=("corp.example.test", "*.corp.example.test"))
    root, outside = tmp_path / "exports", tmp_path / "private"
    root.mkdir()
    outside.mkdir()
    users = (FIXTURES / "synthetic" / "ad-corp.users.json").read_bytes()
    (root / "users.json").write_bytes(users)
    (outside / "users.json").write_bytes(users)
    (root / "link.json").symlink_to(outside / "users.json")

    def attempt(server: RticMCP, path: str) -> Any:
        args = {"engagement_id": eng.id, "path": path, "format": "sharphound", "dry_run": True}
        return run(session(server, [("import_file", args)]))[0]

    server = _setup_server(paths, import_roots=(root,))
    assert payload(attempt(server, str(root / "users.json")))["result"]["accepted"] == 6
    refused = [
        error(attempt(server, str(p)))["message"]
        for p in (
            outside / "users.json",
            outside / "missing.json",  # must not reveal whether a file exists
            root / "link.json",
            root / ".." / "private" / "users.json",
        )
    ]
    assert len(set(refused)) == 1 and "--import-root" in refused[0]
    # Fail closed: without a folder named by the operator, an agent imports nothing.
    assert (
        "--import-root" in error(attempt(_setup_server(paths), str(root / "users.json")))["message"]
    )


def test_engagement_restriction_covers_setup() -> None:
    paths = helpers.workspace()
    alice = helpers.ctx(paths, "human:alice")
    eng = helpers.engagement(alice)
    server = _setup_server(paths, allowed_engagements=frozenset({eng.id}))
    workspace_level = {"create_program", "create_engagement", "install_pack"}
    assert tools(server) & SETUP_TOOLS == SETUP_TOOLS - workspace_level
    # The services refuse as well, whatever a transport registers.
    agent = helpers.ctx(
        paths,
        "agent:claude-code",
        grants=frozenset({Permission.SETUP}),
        allowed_engagements=frozenset({eng.id}),
    )
    with pytest.raises(PermissionDenied):
        eng_svc.create_program(agent, eng_svc.CreateProgram(name="Other"))
    with pytest.raises(PermissionDenied):
        helpers.engagement(agent, name="Other")
    with pytest.raises(PermissionDenied):
        obl.install_builtin(agent, "network")
