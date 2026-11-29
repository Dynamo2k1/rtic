"""Review-task leases: atomic claims (one winner), expiry, release, and no granted authority."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from datetime import timedelta
from pathlib import Path

import pytest

import helpers
from rtic.application import tasks
from rtic.domain import clock
from rtic.errors import Conflict, InvalidTransition, PermissionDenied, ValidationFailed


def _setup(name: str = "tasks") -> tuple[helpers.ServiceContext, str, str]:  # type: ignore[name-defined]
    c = helpers.ctx(helpers.workspace(name))
    eng = helpers.engagement(c)
    t = tasks.create_task(
        c, eng.id, tasks.CreateTask(kind="documentation", title="Document login flow")
    )
    return c, eng.id, t["id"]


def test_claim_release_and_holder_rules() -> None:
    c, eid, tid = _setup()
    a = helpers.ctx(c.paths, "agent:claude-code")
    b = helpers.ctx(c.paths, "agent:codex")
    t = tasks.claim(a, eid, tid, lease_seconds=300)
    assert t["status"] == "claimed" and t["claimed_by_label"] == "agent:claude-code"
    assert t["lease_active"] and t["effective_status"] == "claimed"
    with pytest.raises(Conflict) as err:
        tasks.claim(b, eid, tid)
    assert err.value.details["claimed_by"] == "agent:claude-code"
    with pytest.raises(Conflict):
        tasks.release(b, eid, tid)
    renewed = tasks.claim(a, eid, tid, lease_seconds=600)  # holder renews
    assert renewed["claim_count"] == 2 and renewed["lease_expires_at"] > t["lease_expires_at"]
    out = tasks.release(a, eid, tid, note="drafted notes as proposal prp_x")
    assert out["status"] == "open" and "drafted notes" in out["note"]
    with pytest.raises(InvalidTransition):
        tasks.release(a, eid, tid)
    assert tasks.claim(b, eid, tid)["claimed_by_label"] == "agent:codex"
    for bad in (10, 100_000):
        with pytest.raises(ValidationFailed):
            tasks.claim(a, eid, tid, lease_seconds=bad)


def test_agents_cannot_create_or_close_tasks() -> None:
    c, eid, tid = _setup()
    a = helpers.ctx(c.paths, "agent:claude-code")
    with pytest.raises(PermissionDenied):
        tasks.create_task(a, eid, tasks.CreateTask(kind="documentation", title="x"))
    tasks.claim(a, eid, tid)
    with pytest.raises(PermissionDenied):
        tasks.close(a, eid, tid, "done")
    done = tasks.close(c, eid, tid, "done", "reviewed the notes")
    assert done["status"] == "done" and done["claimed_by"] is None
    with pytest.raises(InvalidTransition):
        tasks.claim(a, eid, tid)
    with pytest.raises(InvalidTransition):
        tasks.close(c, eid, tid, "cancelled", "x")


def test_expired_lease_can_be_taken_over(monkeypatch: pytest.MonkeyPatch) -> None:
    c, eid, tid = _setup()
    a = helpers.ctx(c.paths, "agent:claude-code")
    b = helpers.ctx(c.paths, "agent:codex")
    tasks.claim(a, eid, tid, lease_seconds=60)
    real = clock.utcnow()
    monkeypatch.setattr(tasks, "utcnow", lambda: real + timedelta(seconds=61))
    view = tasks.get_task(b, eid, tid)
    assert view["status"] == "claimed" and view["effective_status"] == "lease_expired"
    assert [x["id"] for x in tasks.list_tasks(b, eid, status="available")["items"]] == [tid]
    took = tasks.claim(b, eid, tid)
    assert took["claimed_by_label"] == "agent:codex"
    with pytest.raises(Conflict):  # the old holder lost the lease
        tasks.release(a, eid, tid)


def test_concurrent_thread_claims_have_one_winner() -> None:
    c, eid, tid = _setup()
    n = 12
    for i in range(n):  # register actors up front; each thread opens its own connection
        helpers.ctx(c.paths, f"agent:client-{i}").close()
    barrier = threading.Barrier(n)
    results: list[str] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        mine = helpers.ctx(c.paths, f"agent:client-{i}")
        barrier.wait()
        try:
            tasks.claim(mine, eid, tid)
            outcome = "won"
        except Conflict:
            outcome = "lost"
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(results) == ["lost"] * (n - 1) + ["won"]
    row = c.conn.execute("SELECT claim_count FROM review_task WHERE id = ?", (tid,)).fetchone()
    assert row[0] == 1


_CLAIM_SCRIPT = """
import json, os, sys, time
from rtic.application import tasks
from rtic.application.context import open_context
from rtic.errors import Conflict
from rtic.storage.paths import workspace_paths
go = sys.argv[3]
while not os.path.exists(go):
    time.sleep(0.005)
c = open_context(workspace_paths(sys.argv[1]), sys.argv[2])
try:
    tasks.claim(c, sys.argv[4], sys.argv[5])
    print(json.dumps({"result": "won"}))
except Conflict:
    print(json.dumps({"result": "lost"}))
"""


def test_concurrent_process_claims_have_one_winner(tmp_path: Path) -> None:
    c, eid, tid = _setup("tasks-proc")
    go = tmp_path / "go"
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", _CLAIM_SCRIPT, "tasks-proc", f"agent:p{i}", str(go), eid, tid],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ},
        )
        for i in range(8)
    ]
    go.write_text("go")
    outs = [p.communicate(timeout=60) for p in procs]
    assert all(p.returncode == 0 for p in procs), [o[1][-500:] for o in outs]
    results = sorted(json.loads(o[0])["result"] for o in outs)
    assert results == ["lost"] * 7 + ["won"]
    events = c.conn.execute(
        "SELECT count(*) FROM audit_event WHERE action = 'task.claim' AND outcome = 'success'"
    ).fetchone()[0]
    assert events == 1


def test_one_active_task_per_subject() -> None:
    c, eid, _ = _setup()
    cmd = tasks.CreateTask(kind="review_obligation", title="r", subject_id="obl_x")
    tasks.create_task(c, eid, cmd)
    with pytest.raises(Conflict):
        tasks.create_task(c, eid, cmd)
