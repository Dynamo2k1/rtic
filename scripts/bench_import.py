#!/usr/bin/env python3
"""Reproducible import benchmark. Writes a synthetic HAR (seed 1) into a temp dir and imports it.

Usage: uv run python scripts/bench_import.py [entries]   (default 10000)
Uses a throwaway RTIC_HOME; no network access.
"""

from __future__ import annotations

import json
import os
import random
import resource
import sys
import tempfile
import time
from pathlib import Path

from rtic.application import engagements as eng_svc
from rtic.application import imports as imp
from rtic.application import scope as scope_svc
from rtic.application.context import open_context
from rtic.application.workspace import init_workspace
from rtic.storage.paths import workspace_paths


def make_har(path: Path, n: int) -> None:
    rnd = random.Random(1)  # noqa: S311 - deterministic benchmark data, not crypto
    entries = []
    for i in range(n):
        host = f"h{i % 50}.example.test"
        entries.append(
            {
                "startedDateTime": "2026-11-01T00:00:00.000Z",
                "request": {
                    "method": rnd.choice(["GET", "POST"]),
                    "url": f"https://{host}/api/v1/resource{i % 400}/item"
                    f"?page={i}&api_key=RTICFAKE{i}",
                    "headers": [
                        {"name": "Authorization", "value": f"Bearer RTICFAKE{i}"},
                        {"name": "X-Trace", "value": str(i)},
                    ],
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps({"a": i, "password": "RTICFAKE"}),
                    },
                },
                "response": {
                    "status": 200,
                    "headers": [],
                    "content": {"size": 2, "mimeType": "application/json", "text": "{}"},
                },
            }
        )
    path.write_text(json.dumps({"log": {"entries": entries}}))


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 10_000
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["RTIC_HOME"] = str(Path(tmp) / "home")
        har = Path(tmp) / "bench.har"
        make_har(har, n)
        paths = workspace_paths("bench")
        init_workspace(paths)
        c = open_context(paths, "human:bench")
        prog = eng_svc.create_program(c, eng_svc.CreateProgram(name="Bench"))
        eng = eng_svc.create_engagement(
            c,
            eng_svc.CreateEngagement(
                program_id=prog.id,
                name="bench",
                objective="benchmark",
                owner="bench",
                authorization_ref="synthetic",
            ),
        )
        scope_svc.create_draft(c, eng.id, scope_svc.DraftFields(source_ref="synthetic"))
        scope_svc.add_rule(
            c,
            eng.id,
            scope_svc.AddRule.model_validate({"effect": "include", "value": "*.example.test"}),
        )
        d = scope_svc.get_version(c, eng.id, "draft")
        scope_svc.approve(c, eng.id, d.id, d.row_version)
        t = time.perf_counter()
        s = imp.import_file(c, eng.id, har)
        dt = time.perf_counter() - t
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        print(
            json.dumps(
                {
                    "entries": s["entries"],
                    "seconds": round(dt, 2),
                    "entries_per_second": round(s["entries"] / dt),
                    "peak_rss_mb": rss,
                    "file_bytes": har.stat().st_size,
                    "new": s["new"],
                }
            )
        )
        c.close()


if __name__ == "__main__":
    main()
