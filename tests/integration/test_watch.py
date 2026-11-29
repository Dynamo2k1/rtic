"""Auto-import folder (rtic watch)."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from test_imports import leak_scan, setup

import helpers
from rtic.application.watch import Watcher, detect_format
from rtic.errors import PermissionDenied, ValidationFailed

FIX = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"


class Clock:
    def __init__(self) -> None:
        self.now = 4_000_000_000.0  # far after any file mtime

    def __call__(self) -> float:
        return self.now


def digest(folder: Path) -> dict[str, str]:
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in folder.iterdir()
        if p.is_file() and not p.is_symlink()
    }


def drop(folder: Path) -> None:
    for name in ("web-a.har", "api-a.openapi.yaml", "web-a.burp.xml", "inventory.csv"):
        shutil.copy(FIX / name, folder / name)
    (folder / "notes.txt").write_text("not an export")
    (folder / ".hidden.har").write_text("{}")
    (folder / "capture.har.part").write_text("{")
    (folder / "sub").mkdir()
    shutil.copy(FIX / "web-a.har", folder / "sub" / "nested.har")


def test_detect_format() -> None:
    cases = {
        "a.har": (b"{}", "har"),
        "a.xml": (b'<?xml version="1.0"?>\n<!DOCTYPE items [ ]><items burpVersion="1">', "burp"),
        "b.xml": (b"<issues></issues>", None),
        "a.yaml": (b"openapi: 3.0.0\n", "openapi"),
        "b.yml": (b"swagger: '2.0'\n", "openapi"),
        "c.yaml": (b"key: value\n", None),
        "a.json": (b'{\n  "openapi": "3.1.0"}', "openapi"),
        "b.json": (b'{"log": {"entries": []}}', "har"),
        "c.json": (b'[{"url": "https://a.example.test/"}]', "inventory-json"),
        "d.json": (b'{"name": "x"}', None),
        "a.csv": (b"url,method\nhttps://a.example.test/,GET\n", "inventory-csv"),
        "b.csv": (b"name,size\nx,1\n", None),
        "a.exe": (b"MZ", None),
    }
    for name, (head, want) in cases.items():
        assert detect_format(Path(name), head) == want, name


def test_watch_imports_settled_supported_files_only(tmp_path: Path) -> None:
    c, eng = setup()
    folder = tmp_path / "drop"
    folder.mkdir()
    drop(folder)
    outside = tmp_path / "outside.har"
    shutil.copy(FIX / "web-a-revised.har", outside)
    (folder / "link.har").symlink_to(outside)
    before = digest(folder)
    clock = Clock()
    w = Watcher(c, eng.id, folder, settle_seconds=2, clock=clock)
    first = w.scan()
    # Unstable on the first look: nothing is imported yet; the symlink is reported and ignored.
    assert [(r.path, r.status) for r in first] == [("link.har", "skipped")]
    results = {r.path: r for r in w.scan()}
    assert {k: v.status for k, v in results.items()} == {
        "api-a.openapi.yaml": "imported",
        "inventory.csv": "imported",
        "notes.txt": "skipped",
        "web-a.burp.xml": "imported",
        "web-a.har": "imported",
    }
    assert results["web-a.burp.xml"].adapter == "burp"
    assert results["api-a.openapi.yaml"].adapter == "openapi"
    adapters = sorted(
        r[0]
        for r in c.conn.execute(
            "SELECT adapter FROM import_batch WHERE engagement_id = ?", (eng.id,)
        )
    )
    assert adapters == ["burp", "har", "inventory", "openapi"]
    assert w.scan() == []  # nothing new
    assert digest(folder) == before  # the operator's files are never modified
    assert leak_scan(c.conn) == []
    # Restart: the state file prevents re-reading old files.
    again = Watcher(c, eng.id, folder, settle_seconds=2, clock=clock)
    assert again.scan() == [] and again.scan() == []


def test_changed_and_duplicate_files(tmp_path: Path) -> None:
    c, eng = setup()
    folder = tmp_path / "drop"
    folder.mkdir()
    shutil.copy(FIX / "web-a.har", folder / "a.har")
    w = Watcher(c, eng.id, folder, settle_seconds=0, clock=Clock())
    w.scan()
    assert [r.status for r in w.scan()] == ["imported"]
    shutil.copy(FIX / "web-a.har", folder / "copy-of-a.har")  # same content, other name
    w.scan()
    (dup,) = w.scan()
    assert dup.status == "duplicate"
    shutil.copy(FIX / "web-a-revised.har", folder / "a.har")  # same name, new content
    w.scan()
    (changed,) = w.scan()
    assert changed.status == "imported" and changed.summary["history"]["material_changes"] > 0


def test_failures_are_reported_not_fatal(tmp_path: Path) -> None:
    c, eng = setup()
    folder = tmp_path / "drop"
    folder.mkdir()
    shutil.copy(FIX / "api-b.swagger.json", folder / "legacy.json")  # needs a base URL
    (folder / "broken.har").write_text('{"log": ')
    w = Watcher(c, eng.id, folder, settle_seconds=0, clock=Clock())
    w.scan()
    results = {r.path: r for r in w.scan()}
    assert results["legacy.json"].status == "failed" and "base URL" in results["legacy.json"].detail
    assert (
        results["broken.har"].status == "failed"
        and "validation_failed" in results["broken.har"].detail
    )
    w2 = Watcher(
        c, eng.id, tmp_path / "drop", base_url="https://legacy.example.test", clock=Clock()
    )
    w2.done.pop("legacy.json")  # an operator would re-run with --base-url
    w2.scan()
    assert [r.status for r in w2.scan() if r.path == "legacy.json"] == ["imported"]


def test_watch_needs_a_human_importer_and_a_real_folder(tmp_path: Path) -> None:
    c, eng = setup()
    agent = helpers.ctx(c.paths, "agent:claude-code")
    with pytest.raises(PermissionDenied):
        Watcher(agent, eng.id, tmp_path)
    with pytest.raises(ValidationFailed):
        Watcher(c, eng.id, tmp_path / "missing")
    other = helpers.engagement(c, name="No scope yet")
    folder = tmp_path / "drop"
    folder.mkdir()
    shutil.copy(FIX / "web-a.har", folder / "a.har")
    w = Watcher(c, other.id, folder, settle_seconds=0, clock=Clock())
    w.scan()
    (r,) = w.scan()
    assert r.status == "failed" and "approved scope" in r.detail
