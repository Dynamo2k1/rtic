"""ffuf, httpx and subfinder output: what is read, what never reaches the workspace."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, get_args

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import inventory
from rtic.application.context import ServiceContext
from rtic.application.watch import detect_format
from rtic.errors import ValidationFailed
from rtic.ingestion.base import HostObservation, HttpObservation
from rtic.ingestion.ffuf import FfufAdapter
from rtic.ingestion.httpx import HttpxAdapter
from rtic.ingestion.subfinder import SubfinderAdapter

FIX = Path(__file__).parents[2] / "fixtures" / "synthetic"
SECRET = "Zx9-seeded-Secret-5512"


def workspace() -> tuple[ServiceContext, str]:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, ["*.example.test"], ["admin.example.test"])
    return c, eng.id


def load(tmp_path: Path, name: str, content: str, adapter: str) -> tuple[Any, str, dict[str, Any]]:
    c, eid = workspace()
    p = tmp_path / name
    p.write_text(content)
    return c, eid, imp.import_file(c, eid, p, adapter=adapter)


def whole_database(c: ServiceContext) -> str:
    return "\n".join(c.conn.iterdump())


def operations(c: ServiceContext, eid: str) -> list[tuple[str, str]]:
    return [(o["method"], o["path"]) for o in inventory.list_operations(c, eid)["items"]]


def evidence(c: ServiceContext) -> list[dict[str, Any]]:
    rows = c.conn.execute("SELECT content FROM evidence_artifact ORDER BY rowid")
    return [json.loads(r["content"]) for r in rows]


# ------------------------------------------------------------------ ffuf


def ffuf(results: list[dict[str, Any]], **config: Any) -> str:
    cfg = {"method": "GET", "url": "https://app.example.test/FUZZ", **config}
    doc = {"commandline": "ffuf", "time": "2026-09-01T10:00:00Z", "results": results, "config": cfg}
    return json.dumps(doc)


def hit(url: str = "https://app.example.test/a", **more: Any) -> dict[str, Any]:
    return {"input": {"FUZZ": "a"}, "position": 1, "status": 200, "url": url, **more}


def test_ffuf_hits_become_operations_with_their_status() -> None:
    c, eid = workspace()
    s = imp.import_file(c, eid, FIX / "ffuf-a.json", adapter="ffuf")
    assert (s["accepted"], s["rejected"]) == (2, 0)
    assert sorted(operations(c, eid)) == [("GET", "/admin"), ("GET", "/backup.zip")]
    first = evidence(c)[0]
    assert first["response"]["status"] == 301 and first["response"]["body_size"] == 169
    assert first["redirect_url"] == "https://app.example.test/admin/"
    assert first["observed_at"] == "2026-09-01T10:00:00Z"


def test_ffuf_secrets_never_reach_the_database(tmp_path: Path) -> None:
    doc = json.loads(
        ffuf(
            [hit(input={"FUZZ": SECRET}, scraper={"x": [SECRET]}, resultfile=f"/home/{SECRET}")],
            method="POST",
            url="https://app.example.test/login",
            headers={"Authorization": f"Bearer {SECRET}", "X-Custom": SECRET},
            postdata=f"user=a&pw={SECRET}",
            cmdline=f"ffuf -H 'X: {SECRET}'",
            proxyurl=f"http://u:{SECRET}@127.0.0.1",
        )
    )
    doc["commandline"] = f"ffuf -H 'X-Custom: {SECRET}' -d 'pw={SECRET}'"
    c, eid, s = load(tmp_path, "f.json", json.dumps(doc), "ffuf")
    assert s["accepted"] == 1 and operations(c, eid) == [("POST", "/a")]
    assert SECRET not in whole_database(c)
    assert any("fuzzed something other than the URL" in w for w in s["warnings"])


def test_ffuf_payload_in_a_query_value_is_redacted(tmp_path: Path) -> None:
    url = f"https://app.example.test/s?token={SECRET}"
    c, _, s = load(tmp_path, "f.json", ffuf([hit(url)]), "ffuf")
    assert s["accepted"] == 1 and SECRET not in whole_database(c)


def test_ffuf_names_another_virtual_host(tmp_path: Path) -> None:
    text = ffuf([hit(host="admin.example.test")])
    _, _, s = load(tmp_path, "f.json", text, "ffuf")
    assert s["accepted"] == 0 and s["rejected"] == 1  # the answer came from a host the URL hides
    assert any("Host header" in w for w in s["warnings"])


def test_ffuf_lines_and_unknown_method_are_read_and_said(tmp_path: Path) -> None:
    lines = "".join(json.dumps(hit(f"https://app.example.test/{x}")) + "\n" for x in "ab")
    c, eid, s = load(tmp_path, "f.jsonl", lines, "ffuf")
    assert sorted(operations(c, eid)) == [("GET", "/a"), ("GET", "/b")]
    assert any("method is not stated" in w for w in s["warnings"])


def test_ffuf_survives_odd_rows() -> None:
    rows: list[Any] = [None, {}, hit(status="x", length=-1, redirectlocation="http://[bad"), hit(7)]
    got = list(FfufAdapter().parse(ffuf(rows).encode()))
    good = [g for g in got if isinstance(g, HttpObservation)]
    assert len(got) == 4 and len(good) == 1
    assert (good[0].response_status, good[0].response_body_size) == (None, None)


# ------------------------------------------------------------------ httpx


def test_httpx_answers_become_operations_and_silence_is_counted() -> None:
    c, eid = workspace()
    s = imp.import_file(c, eid, FIX / "httpx-a.jsonl", adapter="httpx")
    assert s["accepted"] == 2 and s["rejected"] == 0
    assert any("1 probe(s) got no answer" in w for w in s["warnings"])
    assert "old.example.test" not in whole_database(c)
    first, second = evidence(c)
    assert first["tool_report"]["title"] == "Sign in"
    assert first["tool_report"]["technologies"] == ["Nginx:1.24.0", "React"]
    assert first["response"]["media_type"] == "text/html"
    assert second["redirect_url"] == "https://api.example.test/v1/"


def followed(final: str) -> str:
    row = {"url": "https://app.example.test/", "final_url": final, "chain_status_codes": [302, 200]}
    row |= {"status_code": 200, "title": "Admin panel", "content_type": "text/html"}
    return json.dumps(row | {"failed": False, "method": "GET", "content_length": 9}) + "\n"


def test_httpx_a_followed_redirect_is_credited_to_where_it_ended(tmp_path: Path) -> None:
    c, eid, _ = load(tmp_path, "h.jsonl", followed("https://app.example.test/login"), "httpx")
    assert sorted(operations(c, eid)) == [("GET", "/"), ("GET", "/login")]
    first, last = evidence(c)
    assert (first["response"]["status"], first["response"]["media_type"]) == (302, None)
    assert first["redirect_url"].endswith("/login") and "tool_report" not in first
    assert last["response"]["status"] == 200 and last["tool_report"]["title"] == "Admin panel"


def test_httpx_a_redirect_out_of_scope_brings_nothing_back(tmp_path: Path) -> None:
    c, eid, s = load(tmp_path, "h.jsonl", followed("https://admin.example.test/"), "httpx")
    assert (s["accepted"], s["quarantined"]) == (1, 1)
    assert operations(c, eid) == [("GET", "/")]
    assert "Admin panel" not in whole_database(c)


def test_httpx_an_unusable_final_address_is_not_ignored(tmp_path: Path) -> None:
    c, _, s = load(tmp_path, "h.jsonl", followed("//admin.example.test/"), "httpx")
    assert s["accepted"] == 1 and s["rejected"] == 1
    first = evidence(c)[0]
    assert first["response"]["status"] == 302 and "tool_report" not in first
    assert "Admin panel" not in whole_database(c)


@pytest.mark.parametrize("start", ["", "<password>", '"password": "'])
def test_a_very_long_title_is_left_out_whole(tmp_path: Path, start: str) -> None:
    row = {"url": "https://app.example.test/", "status_code": 200, "failed": False}
    row["title"] = start + f"{SECRET} " * 100_000
    started = time.process_time()
    c, _, s = load(tmp_path, "h.jsonl", json.dumps(row), "httpx")
    assert time.process_time() - started < 5 and s["accepted"] == 1
    assert evidence(c)[0]["tool_report"]["title"] == (
        f"[left out: a text of {len(str(row['title']).strip())} characters]"
    )
    assert SECRET not in whole_database(c)


def test_httpx_old_field_names() -> None:
    row = {"url": "https://a.example.test", "status-code": 200, "content-length": 5}
    row |= {"content-type": "text/html", "technologies": ["PHP"], "failed": False}
    obs = next(iter(HttpxAdapter().parse(json.dumps(row).encode())))
    assert isinstance(obs, HttpObservation)
    assert (obs.response_status, obs.response_body_size) == (200, 5)
    assert obs.response_media_type == "text/html" and obs.tool_report["technologies"] == ["PHP"]


def test_httpx_raw_traffic_never_reaches_the_database(tmp_path: Path) -> None:
    row = {
        "url": "https://app.example.test/",
        "status_code": 200,
        "failed": False,
        "method": "GET",
        "title": f"Reset password: {SECRET}",
        "webserver": f"x Authorization: Bearer {SECRET}",
    }
    for k in ("request", "raw_header", "body", "headless_body", "body_preview", "trace"):
        row[k] = f"Cookie: s={SECRET}"
    row |= {"header": {"set_cookie": SECRET}, "extracts": {"k": [SECRET]}}
    row |= {"chain": [{"request": SECRET}], "stored_response_path": f"/home/{SECRET}"}
    c, _, s = load(tmp_path, "h.jsonl", json.dumps(row) + "\n", "httpx")
    assert s["accepted"] == 1 and SECRET not in whole_database(c)


# ------------------------------------------------------------------ subfinder


def test_subfinder_names_become_hosts_and_scope_still_decides() -> None:
    c, eid = workspace()
    s = imp.import_file(c, eid, FIX / "subfinder-a.jsonl", adapter="subfinder")
    assert (s["accepted"], s["quarantined"]) == (3, 1)  # admin.example.test is excluded
    names = {a["identity_key"] for a in inventory.list_assets(c, eid)["items"]}
    assert names == {"app.example.test", "staging.example.test"}
    assert operations(c, eid) == [] and s["new"].get("interface", 0) == 0
    assert any("no time" in w for w in s["warnings"])
    assert evidence(c)[2]["addresses"] == ["192.0.2.20"]


def test_a_name_list_does_not_change_what_is_known_about_a_host() -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX / "web-a.har", adapter="har")
    s = imp.import_file(c, eid, FIX / "subfinder-a.jsonl", adapter="subfinder")
    assert s["history"]["material_changes"] == 0
    assert s["history"]["obligations_marked_stale"] == 0


def test_subfinder_rows() -> None:
    rows = [{"host": "a.example.test", "sources": ["x", "y"]}, {"host": ""}, {"host": "a b"}, 3]
    got = list(SubfinderAdapter().parse("\n".join(map(json.dumps, rows)).encode()))
    good = [g for g in got if isinstance(g, HostObservation)]
    assert len(got) == 4 and good[0].sources == ("x", "y")


# ------------------------------------------------------------------ all three


@pytest.mark.parametrize("adapter", ["ffuf", "httpx", "subfinder"])
@pytest.mark.parametrize("content", ["", "[]", "not json", '{"a": 1}'])
def test_a_wrong_or_empty_file_imports_nothing(tmp_path: Path, adapter: str, content: str) -> None:
    c, eid = workspace()
    p = tmp_path / "x.json"
    p.write_text(content)
    with pytest.raises(ValidationFailed):
        imp.import_file(c, eid, p, adapter=adapter)
    assert c.conn.execute("SELECT count(*) FROM import_batch").fetchone()[0] == 0


def test_the_watch_folder_recognizes_them() -> None:
    for tool, name in (("ffuf", "ffuf-a.json"), ("httpx", "httpx-a.jsonl")):
        head = (FIX / name).read_bytes()[:4096]
        assert detect_format(Path(name), head) == tool
        assert detect_format(Path("x.jsonl"), head) == tool
    head = (FIX / "subfinder-a.jsonl").read_bytes()
    assert detect_format(Path("subfinder-a.jsonl"), head) == "subfinder"
    line = json.dumps(hit()).encode()
    assert detect_format(Path("out.jsonl"), line) == "ffuf"
    long = (
        b'{"timestamp":"2026-09-01T10:05:00Z","url":"https://a.example.test","input":"a","body":"'
    )
    assert detect_format(Path("out.json"), long + b"x" * 5000) == "httpx"
    assert detect_format(Path("x.json"), b'{"host": "a", "name": "b"}') is None


def test_every_door_offers_every_adapter() -> None:
    from rtic.interfaces.cli.main import _ADAPTER_FOR_KIND
    from rtic.interfaces.web.api import adapters

    names = set(get_args(imp.AdapterName))
    assert set(imp.ADAPTERS) == names == set(_ADAPTER_FOR_KIND.values())
    listed = {i["name"] for i in adapters(None)}  # type: ignore[arg-type]
    assert listed == {n.removesuffix("-json").removesuffix("-csv") for n in names}
    js = Path(imp.__file__).parents[1] / "interfaces" / "web" / "static" / "js" / "views-admin.mjs"
    block = js.read_text().split("const ADAPTERS = [", 1)[1].split("];", 1)[0]
    assert all(f'["{n}",' in block for n in names)
