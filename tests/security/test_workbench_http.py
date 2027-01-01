"""Workbench transport security over real loopback HTTP (ADR-0012).

Each test starts the real server on 127.0.0.1 with an ephemeral port and talks to it with
http.client. The conftest socket guard allows loopback for these tests only (marker
`network_allowed`).
"""

from __future__ import annotations

import base64
import http.client
import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import obligations as obl
from rtic.errors import ValidationFailed
from rtic.interfaces.web.api import router
from rtic.interfaces.web.server import Workbench

pytestmark = pytest.mark.network_allowed
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"


@dataclass
class Resp:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Client:
    server: Workbench
    cookie: str | None = None
    csrf: str | None = None

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        *,
        host: str | None = None,
    ) -> Resp:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{self.server.port}"}
        if self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers or {})
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        out = Resp(r.status, {k.lower(): v for k, v in r.getheaders()}, r.read())
        conn.close()
        return out

    def login(self) -> None:
        r = self.request("GET", f"/login?token={self.server.token}")
        assert r.status == 303 and r.headers["location"] == "/"
        self.cookie = r.headers["set-cookie"].split(";", 1)[0]
        self.csrf = self.request("GET", "/api/session").json()["result"]["csrf"]

    def get(self, path: str) -> Resp:
        return self.request("GET", "/api" + path)

    def post(self, path: str, payload: Any, **overrides: str) -> Resp:
        headers = {
            "Origin": self.server.origin,
            "Content-Type": "application/json",
            "X-RTIC-CSRF": self.csrf or "",
        }
        headers.update(overrides)
        headers = {k: v for k, v in headers.items() if v != "<omit>"}
        return self.request("POST", "/api" + path, json.dumps(payload).encode(), headers)


@pytest.fixture
def wb() -> Iterator[tuple[Client, str]]:
    paths = helpers.workspace()
    c = helpers.ctx(paths, "human:tester")
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    imp.import_file(c, eng.id, FIXTURES / "web-a.har")
    c.close()
    server = Workbench(paths, "human:tester", router, quiet=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    client = Client(server)
    try:
        yield client, eng.id
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def audit_count(client: Client, action: str) -> int:
    conn = helpers.ctx(client.server.paths).conn
    return int(
        conn.execute("SELECT count(*) FROM audit_event WHERE action = ?", (action,)).fetchone()[0]
    )


# ------------------------------------------------------------------ launch rules


def test_refuses_agents_and_non_loopback_addresses() -> None:
    paths = helpers.workspace()
    with pytest.raises(ValidationFailed, match="human"):
        Workbench(paths, "agent:claude-code", router)
    for host in ("0.0.0.0", "192.0.2.1", "::", "localhost"):
        with pytest.raises(ValidationFailed, match="loopback"):
            Workbench(paths, "human:tester", router, host=host)


# ------------------------------------------------------------------ session


def test_no_session_no_data(wb: tuple[Client, str]) -> None:
    client, eid = wb
    assert client.request("GET", "/").status == 401
    assert client.request("GET", "/js/app.mjs").status == 401
    r = client.get(f"/e/{eid}/brief")
    assert r.status == 401 and r.json()["error"]["code"] == "unauthenticated"
    assert client.request("GET", "/login?token=wrong").status == 403
    assert client.request("GET", "/login").status == 403
    client.cookie = "rtic_session=forged"
    assert client.get("/session").status == 401


def test_login_sets_strict_httponly_cookie(wb: tuple[Client, str]) -> None:
    client, _ = wb
    r = client.request("GET", f"/login?token={client.server.token}")
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"rtic_session_{client.server.port}=")  # per-port: no cross-talk
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie
    assert client.server.token not in r.headers["location"] + cookie
    client.cookie = cookie.split(";", 1)[0]
    page = client.request("GET", "/")
    assert page.status == 200 and b'<script type="module" src="/js/app.mjs">' in page.body


def test_host_header_must_name_the_loopback_origin(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    for host in ("evil.test", f"evil.test:{client.server.port}", "127.0.0.1", "127.0.0.2:80"):
        r = client.request("GET", f"/api/e/{eid}/brief", host=host)
        assert r.status == 421, host
    assert (
        client.request("GET", f"/api/e/{eid}/brief", host=f"localhost:{client.server.port}").status
        == 200
    )


def test_security_headers_everywhere(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    for r in (
        client.request("GET", "/"),
        client.request("GET", "/app.css"),
        client.get(f"/e/{eid}/brief"),
        client.get("/nope"),
        client.request("GET", "/missing.css"),
    ):
        csp = r.headers["content-security-policy"]
        assert "default-src 'none'" in csp and "script-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["x-frame-options"] == "DENY"


def test_static_files_are_allowlisted(wb: tuple[Client, str]) -> None:
    client, _ = wb
    client.login()
    assert (
        client.request("GET", "/js/app.mjs").headers["content-type"].startswith("text/javascript")
    )
    for path in (
        "/js/../server.py",
        "/%2e%2e/server.py",
        "/js/x/y.mjs",
        "/server.py",
        "/api.py",
        "/static/app.css",
        "/js/app.mjs.map",
    ):
        assert client.request("GET", path).status == 404, path


# ------------------------------------------------------------------ writes


def test_writes_need_origin_json_and_csrf(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    before = audit_count(client, "scope.draft")
    bad = [
        {"Origin": "<omit>"},
        {"Origin": "http://evil.test"},
        {"Origin": f"http://localhost:{client.server.port}"},  # not the bound origin
        {"Content-Type": "text/plain"},
        {"Content-Type": "application/x-www-form-urlencoded"},
        {"X-RTIC-CSRF": "<omit>"},
        {"X-RTIC-CSRF": "wrong"},
    ]
    for override in bad:
        r = client.post(f"/e/{eid}/scope/draft", {"copy_active": True}, **override)
        assert r.status == 403, override
    assert audit_count(client, "scope.draft") == before
    ok = client.post(f"/e/{eid}/scope/draft", {"copy_active": True})
    assert ok.status == 200 and ok.json()["result"]["status"] == "draft"
    row = (
        helpers.ctx(client.server.paths)
        .conn.execute(
            "SELECT a.kind || ':' || a.name FROM audit_event e JOIN actor a ON a.id = e.actor_id"
            " WHERE e.action = 'scope.draft' ORDER BY e.seq DESC LIMIT 1"
        )
        .fetchone()
    )
    assert row[0] == "human:tester"


def test_bodies_are_validated_strictly(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    r = client.post(f"/e/{eid}/scope/draft", {"copy_active": True, "unknown": 1})
    assert r.status == 400 and r.json()["error"]["code"] == "validation_failed"
    assert r.json()["error"]["details"]["errors"][0]["field"] == "unknown"
    raw = client.request(
        "POST",
        f"/api/e/{eid}/scope/draft",
        b"{not json",
        {
            "Origin": client.server.origin,
            "Content-Type": "application/json",
            "X-RTIC-CSRF": client.csrf or "",
        },
    )
    assert raw.status == 400
    big = client.request(
        "POST",
        f"/api/e/{eid}/scope/draft",
        b"{}",
        {
            "Origin": client.server.origin,
            "Content-Type": "application/json",
            "X-RTIC-CSRF": client.csrf or "",
            "Content-Length": str(2 * 1024 * 1024),
        },
    )
    assert big.status == 400


def test_methods_paths_and_error_mapping(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    assert client.get("/no/such/path").status == 404
    assert client.request("PUT", f"/api/e/{eid}/scope/draft").status == 405
    assert client.request("DELETE", "/").status == 405
    assert client.get(f"/e/{eid}/report/json").status == 405  # downloads are POST only
    nf = client.get(f"/e/{eid}/records/opr_00000000000000000000000000")
    assert nf.status == 404 and nf.json()["error"]["code"] == "not_found"
    other = client.get("/e/eng_00000000000000000000000000/brief")
    assert other.status == 404
    lim = client.get(f"/e/{eid}/operations?limit=100000")
    assert lim.status == 400


def test_permission_denied_maps_to_403_and_is_audited(wb: tuple[Client, str]) -> None:
    client, _ = wb
    client.login()
    lead = helpers.ctx(client.server.paths, "human:other-lead")
    eng = helpers.engagement(lead, name="Led by someone else")
    from rtic.application import scope

    scope.create_draft(lead, eng.id)
    scope.add_rule(
        lead, eng.id, scope.AddRule.model_validate({"effect": "include", "value": "b.example.test"})
    )
    draft = scope.get_version(lead, eng.id, "draft")
    r = client.post(
        f"/e/{eng.id}/scope/{draft.id}/approve", {"expected_row_version": draft.row_version}
    )
    assert r.status == 403 and r.json()["error"]["code"] == "permission_denied"
    denied = lead.conn.execute(
        "SELECT count(*) FROM audit_event WHERE action = 'scope.approve' AND outcome = 'denied'"
    ).fetchone()[0]
    assert denied == 1


def test_internal_errors_do_not_leak(
    wb: tuple[Client, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, eid = wb
    client.login()
    from rtic.application import briefing

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("secret internal detail /home/someone/path")

    monkeypatch.setattr(briefing, "engagement_brief", boom)
    r = client.get(f"/e/{eid}/brief")
    assert r.status == 500 and r.json()["error"]["code"] == "internal_error"
    assert b"secret internal detail" not in r.body and b"Traceback" not in r.body


# ------------------------------------------------------------------ data paths


def test_evidence_is_served_as_inert_json(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    page = client.get(f"/e/{eid}/evidence?limit=200").json()["result"]
    assert page["items"] and "notice" in page
    evd = page["items"][0]["id"]
    r = client.get(f"/e/{eid}/records/{evd}")
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()["result"]["notice"]
    assert b"rticfake" not in r.body.lower()


def test_report_download_is_audited_post(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    before = audit_count(client, "report.download")
    r = client.post(f"/e/{eid}/report/markdown", {})
    assert r.status == 200 and r.headers["content-type"].startswith("text/markdown")
    assert 'attachment; filename="' in r.headers["content-disposition"]
    assert b"## Limitations" in r.body
    assert audit_count(client, "report.download") == before + 1
    archive = client.post(f"/e/{eid}/export", {})
    assert archive.status == 200 and archive.body[:2] == b"PK"
    assert not list((client.server.paths.root / "tmp").iterdir())  # temp files removed


def test_upload_import_preview_then_commit(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    content = base64.b64encode((FIXTURES / "api-a.openapi.yaml").read_bytes()).decode()
    body = {"adapter": "openapi", "filename": "../../etc/api.yaml", "content_base64": content}
    preview = client.post(f"/e/{eid}/import", {**body, "dry_run": True}).json()["result"]
    assert preview["dry_run"] and preview["accepted"] == 8
    assert preview["source_name"] == "api.yaml"  # path components from the browser are dropped
    committed = client.post(f"/e/{eid}/import", {**body, "dry_run": False}).json()["result"]
    assert not committed["dry_run"] and committed["batch_id"]
    again = client.post(f"/e/{eid}/import", {**body, "dry_run": False}).json()["result"]
    assert again["duplicate_of"] == committed["batch_id"]
    bad = client.post(f"/e/{eid}/import", {**body, "content_base64": "%%%"})
    assert bad.status == 400
    assert not list((client.server.paths.root / "tmp").iterdir())


def test_coverage_set_filter_and_surface_map(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    assert client.get(f"/e/{eid}/obligations?set=bogus").status == 400
    ops = client.get(f"/e/{eid}/operations").json()["result"]["items"]
    m = client.get(f"/e/{eid}/map?root={ops[0]['id']}").json()["result"]
    assert m["nodes"][0]["label"].startswith(ops[0]["method"])
    assert client.get(f"/e/{eid}/map?root=opr_nope").status == 404
    assert client.get(f"/e/{eid}/map?open=;drop,..,grp:x").status == 200
    path = ops[0]["path"]
    hits = client.get(f"/e/{eid}/find?q={path}").json()["result"]["items"]
    assert ops[0]["id"] in {x["id"] for x in hits}
    assert client.get(f"/e/{eid}/find?q=x").status == 400


def test_login_token_never_logged(capsys: pytest.CaptureFixture[str]) -> None:
    paths = helpers.workspace()
    server = Workbench(paths, "human:tester", router, quiet=False)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        client = Client(server)
        client.request("GET", f"/login?token={server.token}")
        client.request("GET", "/login?token=guess")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    err = capsys.readouterr().err
    assert "/login" in err and server.token not in err and "guess" not in err


def test_pulse_changes_only_when_the_engagement_changes(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    first = client.get(f"/e/{eid}/pulse").json()["result"]
    again = client.get(f"/e/{eid}/pulse").json()["result"]
    assert first["seq"] == again["seq"] > 0  # reads do not move the pulse
    client.post(f"/e/{eid}/scope/draft", {"copy_active": True})
    after = client.get(f"/e/{eid}/pulse").json()["result"]
    assert after["seq"] > first["seq"]
    assert after["latest"]["action"] == "scope.draft" and after["latest"]["actor"] == "human:tester"


def test_directory_objects_are_listed_and_filtered(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    c = helpers.ctx(client.server.paths, "human:tester")
    imp.import_file(c, eid, FIXTURES / "ad-corp.users.json", adapter="sharphound")
    page = client.get(f"/e/{eid}/entities?type=user&limit=4").json()["result"]
    assert len(page["items"]) == 4 and page["next_cursor"]
    assert client.get(f"/e/{eid}/entities?type=group").json()["result"]["items"] == []
    assert client.get(f"/e/{eid}/brief").json()["result"]["inventory"]["entities"] == 6
    assert client.get(f"/e/{eid}/entities?kind=nonsense").status == 400


def test_coverage_map_and_trend_routes(wb: tuple[Client, str]) -> None:
    client, eid = wb
    client.login()
    c = helpers.ctx(client.server.paths, "human:tester")
    obl.install_builtin(c, "web-api")
    obl.generate_plan(c, eid, "web-api")
    m = client.get(f"/e/{eid}/coverage-map").json()["result"]
    control, asset = m["controls"][0]["control_id"], m["assets"][0]["id"]
    cell = m["controls"][0]["cells"][asset]["counts"]
    q = f"control={control}&asset={asset}&limit=200"
    assert len(client.get(f"/e/{eid}/obligations?{q}").json()["result"]["items"]) == sum(
        cell.values()
    )
    state, n = next(iter(cell.items()))
    page = client.get(f"/e/{eid}/obligations?{q}&state={state}").json()["result"]
    assert len(page["items"]) == n
    trend = client.get(f"/e/{eid}/coverage-trend").json()["result"]
    assert trend["points"][-1]["applicable"] > 0
    assert client.get(f"/e/{eid}/coverage-map?pack=nope").status in (400, 404)
