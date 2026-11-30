"""MCP setup mode (rtic mcp serve --allow-setup): an agent prepares an engagement end to end,
while approval, review and export stay human-only."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mcp import Client
from test_mcp import error, payload, run, session

import helpers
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
    server = RticMCP(paths, "agent:claude-code", allow_setup=True, operator="human:alice")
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
    assert d["rules_added"] == 3 and "rtic scope approve" in d["next_step"]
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
