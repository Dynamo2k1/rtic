"""Auto-import folder: import new tool exports dropped into an operator-chosen directory.

The watcher is a convenience loop around ``imports.import_file``. Each file goes through the same
pipeline as a manual import (validate, redact, classify scope, atomic commit, audit), under the
human actor who started the watcher. It never contacts anything and never modifies, moves or
deletes the operator's files.

- **Format:** detected from the extension and the first bytes. Unknown files are skipped and
  reported, never guessed.
- **Stability:** a file is imported only once its size and modification time are unchanged across
  a full poll and it is older than ``settle_seconds``, so a tool still writing an export is not
  read half-done.
- **Idempotency:** the import pipeline already refuses identical content (same SHA-256 and
  options). The watcher also remembers what it handled in ``<workspace>/watch/<engagement>.json``,
  so restarts do not re-read old files.
- **Safety:** only regular files directly in the folder (not subfolders), never symlinks, hidden
  files or temporary files (``.part``, ``.tmp``, ``~``). Size limits come from the import pipeline.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rtic.application import imports
from rtic.application.context import ServiceContext
from rtic.domain.enums import Permission
from rtic.errors import RticError, ValidationFailed

HEAD_BYTES = 4096
_NUCLEI_HEAD = re.compile(r'\[?\s*\{\s*"(?:template|template-url|template-id|templateID)"\s*:')
_FFUF_HEAD = re.compile(r'\{\s*"commandline"\s*:')
_HTTPX_HEAD = re.compile(r'\{"timestamp":"')
SKIP_SUFFIXES = (".part", ".tmp", ".crdownload", ".swp", "~")


def detect_format(path: Path, head: bytes) -> str | None:
    """Adapter name for a file, or None when it is not a supported export. Content wins over the
    extension where they disagree, and nothing ambiguous is guessed."""
    name = path.name.lower()
    text = head.decode("utf-8", "ignore").lstrip("﻿ \t\r\n")
    if name.endswith(".har"):
        return "har"
    if name.endswith((".xml", ".nessus")):
        if "<NessusClientData_v2" in text:
            return "nessus"
        if "<nmaprun" in text:
            return "nmap"
        return "burp" if "<items" in text else None
    if name.endswith(".csv"):
        first = text.splitlines()[0].lower() if text else ""
        return "inventory-csv" if "url" in [c.strip() for c in first.split(",")] else None
    if name.endswith((".yaml", ".yml")):
        return "openapi" if ("openapi:" in text or "swagger:" in text) else None
    if name.endswith((".json", ".jsonl")):
        if _NUCLEI_HEAD.match(text):
            return "nuclei"
        if tool := _web_tool(text):
            return tool
    if name.endswith(".json"):
        compact = "".join(text[:HEAD_BYTES].split())
        if compact.startswith("[") and '"product":{"name":"Prowler"' in compact:
            return "prowler"
        if '"openapi":' in compact or '"swagger":' in compact:
            return "openapi"
        # SharpHound: {"meta": {"methods": ...}} first, or {"data": [{"Properties": ...}]}
        if compact.startswith('{"meta":{"methods":') or (
            compact.startswith('{"data":[') and '"ObjectIdentifier":' in compact
        ):
            return "sharphound"
        if compact.startswith('{"log":') or '"log":{' in compact[:200]:
            return "har"
        if compact.startswith("[") or '"items":[' in compact:
            return "inventory-json"
    return None


def _web_tool(text: str) -> str | None:
    """ffuf, httpx or subfinder, from the keys of the first line."""
    if _FFUF_HEAD.match(text):
        return "ffuf"
    if _HTTPX_HEAD.match(text) and '"url":"' in text and '"input":"' in text:
        return "httpx"  # its lines can be longer than what is read here
    try:
        row = json.loads(text.split("\n", 1)[0])
    except (json.JSONDecodeError, RecursionError):
        return None
    keys = row.keys() if isinstance(row, dict) else set()
    if "url" in keys and "position" in keys and isinstance(row.get("input"), dict):
        return "ffuf"
    if {"url", "failed"} <= keys and keys & {"status_code", "status-code"}:
        return "httpx"
    if "host" in keys and keys & {"source", "sources"} and "url" not in keys:
        return "subfinder"
    return None


@dataclass
class WatchResult:
    path: str
    status: str  # imported | duplicate | skipped | failed | waiting
    adapter: str | None = None
    detail: str = ""
    summary: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"file": self.path, "status": self.status, "adapter": self.adapter}
        if self.detail:
            out["detail"] = self.detail
        if self.summary:
            out["summary"] = {
                k: self.summary.get(k)
                for k in ("batch_id", "entries", "accepted", "quarantined", "rejected")
            }
        return out


class Watcher:
    """Poll one folder for one engagement. ``scan()`` performs a single pass."""

    def __init__(
        self,
        ctx: ServiceContext,
        engagement_id: str,
        folder: Path,
        *,
        base_url: str | None = None,
        settle_seconds: float = 2.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        eng = ctx.engagement(engagement_id)
        ctx.require(
            Permission.IMPORT,
            action="watch.start",
            subject_type="import_batch",
            engagement_id=eng.id,
        )
        folder = folder.expanduser()
        if not folder.is_dir():
            raise ValidationFailed("watch folder does not exist or is not a directory")
        self.ctx = ctx
        self.eid = eng.id
        self.folder = folder.resolve()
        self.base_url = base_url
        self.settle = settle_seconds
        self.clock = clock
        self.state_path = ctx.paths.root / "watch" / f"{eng.id}.json"
        self.done: dict[str, str] = self._load_state()
        self.seen: dict[str, tuple[int, int]] = {}  # name -> (size, mtime_ns) at the last poll

    def _load_state(self) -> dict[str, str]:
        try:
            data = json.loads(self.state_path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}
        if data.get("folder") != str(self.folder):
            return {}
        return {str(k): str(v) for k, v in data.get("done", {}).items()}

    def _save_state(self) -> None:
        self.state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"folder": str(self.folder), "done": self.done}, fh, sort_keys=True)
        os.replace(tmp, self.state_path)

    def scan(self) -> list[WatchResult]:
        results: list[WatchResult] = []
        try:
            entries = sorted(os.scandir(self.folder), key=lambda e: e.name)
        except OSError as exc:
            raise ValidationFailed(f"cannot read watch folder: {exc.strerror}") from exc
        for entry in entries:
            name = entry.name
            if name.startswith(".") or name.lower().endswith(SKIP_SUFFIXES):
                continue
            if entry.is_symlink():
                if self.done.get(name) != "symlink":
                    self.done[name] = "symlink"
                    results.append(WatchResult(name, "skipped", detail="symlinks are not followed"))
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            fingerprint = f"{st.st_size}:{st.st_mtime_ns}"
            if self.done.get(name) == fingerprint:
                continue
            previous = self.seen.get(name)
            self.seen[name] = (st.st_size, st.st_mtime_ns)
            stable = previous == (st.st_size, st.st_mtime_ns)
            if not stable or self.clock() - st.st_mtime < self.settle:
                results.append(WatchResult(name, "waiting", detail="file still changing"))
                continue
            results.append(self._import(Path(entry.path), name, fingerprint))
        done = [r for r in results if r.status != "waiting"]
        if done:
            self._save_state()
        return done

    def scan_settled(self) -> list[WatchResult]:
        """Two passes around the settle time, for one-shot use (``rtic watch --once``)."""
        first = self.scan()
        time.sleep(max(self.settle, 0.2) + 0.1)
        return first + self.scan()

    def _import(self, path: Path, name: str, fingerprint: str) -> WatchResult:
        try:
            with open(path, "rb") as fh:
                head = fh.read(HEAD_BYTES)
        except OSError as exc:
            return WatchResult(name, "failed", detail=f"cannot read: {exc.strerror}")
        adapter = detect_format(path, head)
        if adapter is None:
            self.done[name] = fingerprint
            return WatchResult(
                name,
                "skipped",
                detail="not a recognised HAR, Burp, nmap, OpenAPI, SharpHound or inventory file",
            )
        try:
            summary = imports.import_file(
                self.ctx,
                self.eid,
                path,
                adapter=adapter,
                base_url=self.base_url if adapter == "openapi" else None,
            )
        except RticError as exc:
            # Recorded as handled: the same bytes fail the same way. A changed file is retried.
            self.done[name] = fingerprint
            return WatchResult(name, "failed", adapter, detail=f"{exc.code}: {exc}")
        self.done[name] = fingerprint
        status = "duplicate" if summary.get("duplicate_of") else "imported"
        return WatchResult(name, status, adapter, summary=summary)

    def run(
        self,
        on_result: Callable[[WatchResult], None],
        *,
        interval: float = 5.0,
        stop: Callable[[], bool] = lambda: False,
    ) -> None:
        while not stop():
            for result in self.scan():
                on_result(result)
            time.sleep(interval)
