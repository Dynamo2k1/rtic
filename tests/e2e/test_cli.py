"""End-to-end: real `rtic` processes against a temporary RTIC_HOME (no mocks of our code)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

GUARDED = Path(__file__).with_name("guarded_cli.py")


def rtic(home: Path, *args: str, actor: str = "human:alice", check: bool = True) -> Any:
    env = {**os.environ, "RTIC_HOME": str(home), "RTIC_ACTOR": actor}
    env.pop("RTIC_WORKSPACE", None)
    proc = subprocess.run(
        [sys.executable, str(GUARDED), "--json", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert "NETWORK_ATTEMPT" not in proc.stderr, proc.stderr
    assert proc.returncode != 97
    payload = json.loads(proc.stdout) if proc.stdout.strip() else None
    if check:
        assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
        assert payload is not None and payload["ok"] is True
        return payload["result"]
    return proc.returncode, payload


def _setup(home: Path) -> tuple[str, str]:
    rtic(home, "init")
    rtic(home, "program", "create", "Synthetic Corp")
    a = rtic(
        home,
        "engagement",
        "create",
        "--program",
        "Synthetic Corp",
        "--name",
        "Web A",
        "--objective",
        "Assess app A",
        "--owner",
        "alice",
        "--authorization-ref",
        "SOW-SYN-1",
    )["id"]
    b = rtic(
        home,
        "engagement",
        "create",
        "--program",
        "Synthetic Corp",
        "--name",
        "Web B",
        "--objective",
        "Assess app B",
        "--owner",
        "alice",
        "--authorization-ref",
        "SOW-SYN-2",
    )["id"]
    return a, b


def _approve_scope(
    home: Path, eng: str, includes: list[str], excludes: list[str]
) -> dict[str, Any]:
    rtic(
        home,
        "scope",
        "draft",
        eng,
        "--source-ref",
        "fixtures/scope.md",
        "--permit",
        "web application testing",
        "--prohibit",
        "denial of service",
    )
    for v in includes:
        rtic(home, "scope", "add-rule", eng, "include", v)
    for v in excludes:
        rtic(home, "scope", "add-rule", eng, "exclude", v)
    draft = rtic(home, "scope", "show", eng, "--version", "draft")
    return rtic(
        home,
        "scope",
        "approve",
        eng,
        "--version",
        draft["id"],  # type: ignore[no-any-return]
        "--expected-version",
        str(draft["row_version"]),
    )


def test_phase1_exit_gate_workflow(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, b = _setup(home)
    sv = _approve_scope(home, a, ["*.example.test", "192.0.2.0/24"], ["admin.example.test"])
    assert sv["status"] == "approved" and sv["version_no"] == 1

    # Each invocation below is a fresh process: state persists across restarts.
    assert rtic(home, "scope", "classify", a, "app.example.test")["decision"] == "allow"
    excluded = rtic(home, "scope", "classify", a, "https://admin.example.test/")
    assert excluded["decision"] == "deny" and excluded["matched_rule_ids"]
    assert rtic(home, "scope", "classify", a, "http://127.1/")["decision"] == "needs_review"
    assert (
        rtic(home, "scope", "classify", a, "app.example.test", "--activity", "denial of service")[
            "decision"
        ]
        == "deny"
    )
    # Isolation: engagement B has no approved scope, and A's scope does not leak into it.
    assert rtic(home, "scope", "classify", b, "app.example.test")["decision"] == "deny"

    # Engagement list and audit trail.
    assert {e["id"] for e in rtic(home, "engagement", "list")} == {a, b}
    actions = [e["action"] for e in rtic(home, "audit", a)]
    assert actions[0] == "engagement.create" and "scope.approve" in actions

    # Doctor reports healthy and never prints rule values or targets.
    code, report = rtic(home, "doctor", check=False)
    assert code == 0 and report["ok"], report
    assert "example.test" not in json.dumps(report)


def test_agent_actor_cannot_approve_via_cli(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    rtic(home, "scope", "draft", a, "--source-ref", "doc")
    rtic(home, "scope", "add-rule", a, "include", "app.example.test")
    draft = rtic(home, "scope", "show", a, "--version", "draft")
    code, payload = rtic(
        home,
        "scope",
        "approve",
        a,
        "--version",
        draft["id"],
        "--expected-version",
        str(draft["row_version"]),
        actor="agent:claude-code",
        check=False,
    )
    assert code == 4 and payload["error"]["code"] == "permission_denied"
    code, payload = rtic(
        home,
        "scope",
        "add-rule",
        a,
        "include",
        "evil.example.test",
        actor="agent:claude-code",
        check=False,
    )
    assert code == 4
    # Reads are allowed for agents.
    assert rtic(home, "scope", "show", a, "--version", "draft", actor="agent:claude-code")


def test_error_exit_codes(tmp_path: Path) -> None:
    home = tmp_path / "home"
    code, payload = rtic(home, "engagement", "list", check=False)
    assert code == 6 and payload["error"]["code"] == "workspace_error"
    a, _ = _setup(home)
    code, payload = rtic(home, "scope", "add-rule", a, "include", "x.example.test", check=False)
    assert code == 3  # no draft
    rtic(home, "scope", "draft", a)
    code, payload = rtic(home, "scope", "add-rule", a, "include", "app.*.example.test", check=False)
    assert code == 2 and payload["error"]["code"] == "validation_failed"
    code, payload = rtic(home, "scope", "show", "eng_01JDX9W3K8Q4V7T2M5N6P8R0SA", check=False)
    assert code == 3


def test_concurrent_processes_single_draft(tmp_path: Path) -> None:
    """Independent processes racing to create a draft: exactly one wins, no corruption."""
    home = tmp_path / "home"
    a, _ = _setup(home)

    def attempt(_: int) -> int:
        code, _payload = rtic(home, "scope", "draft", a, check=False)
        return int(code)

    with ThreadPoolExecutor(max_workers=6) as pool:
        codes = list(pool.map(attempt, range(6)))
    assert codes.count(0) == 1, codes
    assert all(c in (0, 5) for c in codes), codes
    versions = rtic(home, "scope", "history", a)
    assert len(versions) == 1
    code, report = rtic(home, "doctor", check=False)
    assert code == 0 and report["ok"]


@pytest.mark.parametrize("cmd", [["--help"], ["scope", "--help"], ["--version"]])
def test_help_runs(tmp_path: Path, cmd: list[str]) -> None:
    env = {**os.environ, "RTIC_HOME": str(tmp_path)}
    proc = subprocess.run(
        [sys.executable, str(GUARDED), *cmd],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_cli_import_flow(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    har = str(Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "web-a.har")
    preview = rtic(home, "import", "file", a, har, "--dry-run")
    assert preview["dry_run"] and preview["entries"] == 17
    assert rtic(home, "import", "list", a) == []
    first = rtic(home, "import", "file", a, har)
    again = rtic(home, "import", "file", a, har)
    assert again["duplicate_of"] == first["batch_id"]
    ops = rtic(home, "inventory", "operations", a, "--limit", "200")["items"]
    assert ops and all(o["scope_decision"] in ("allow", "needs_review") for o in ops)
    rec = rtic(home, "inventory", "show", a, ops[0]["id"])
    assert rec["type"] == "operation" and rec["provenance"]
    assert rtic(home, "inventory", "search", a, "graphql")["items"]
    code, _payload = rtic(
        home,
        "import",
        "file",
        a,
        har,
        "--idempotency-key",
        "x",
        actor="agent:claude-code",
        check=False,
    )
    assert code == 4


def test_cli_obligation_flow(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    har = str(Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "web-a.har")
    rtic(home, "import", "file", a, har)
    rtic(home, "pack", "install", "web-api")
    rtic(home, "context", "create", a, "role:user")
    plan = rtic(home, "plan", a)
    assert plan["created"] == 64
    cov = rtic(home, "coverage", a)
    assert cov["execution_completion"]["numerator"] == 0
    o = rtic(home, "obligation", "list", a, "--control", "WEBAPI-ERROR-HANDLING", "--limit", "1")
    ob = o["items"][0]
    ev = rtic(home, "inventory", "show", a, ob["subject_id"])["evidence"][0]
    done = rtic(
        home,
        "obligation",
        "attempt",
        a,
        ob["id"],
        "no_issue_observed",
        "--summary",
        "error responses reviewed",
        "--evidence",
        ev,
        "--expected-version",
        str(ob["row_version"]),
    )
    assert done["execution"] == "completed"
    rtic(
        home,
        "obligation",
        "review",
        a,
        ob["id"],
        "accepted",
        "--expected-version",
        str(done["row_version"]),
    )
    cov = rtic(home, "coverage", a)
    assert cov["evidence_reviewed_coverage"]["numerator"] == 1
    brief = rtic(home, "brief", a)
    assert brief["accepted"]["results_total"] == 1 and brief["next_steps"]
    # A quote is checked against the evidence, and a missing baseline is pointed out.
    o = rtic(home, "obligation", "list", a, "--control", "WEBAPI-INPUT-VALIDATION", "--limit", "1")
    ob2 = o["items"][0]
    base = ("obligation", "attempt", a, ob2["id"], "issue_observed", "--summary", "s")
    base += ("--expected-version", str(ob2["row_version"]), "--proof", ev, "--not-tried", "PUT")
    code, refused = rtic(home, *base, "--quote", "not in the evidence", check=False)
    assert code != 0 and "quote not found" in refused["error"]["message"]
    seen = rtic(home, *base, "--quote", "example.test/")
    assert [w["code"] for w in seen["warnings"]] == ["proof_without_baseline"]
    # An agent may propose but not record or review.
    code, _ = rtic(
        home,
        "obligation",
        "review",
        a,
        ob["id"],
        "disputed",
        "--note",
        "x",
        "--expected-version",
        "99",
        actor="agent:claude-code",
        check=False,
    )
    assert code == 4
    prop = rtic(
        home,
        "obligation",
        "attempt",
        a,
        ob["id"],
        "inconclusive",
        "--summary",
        "s",
        "--expected-version",
        "0",
        "--propose",
        actor="agent:claude-code",
    )
    assert prop["status"] == "proposed"
    # Human side of the proposal flow, via CLI.
    pending = rtic(home, "obligation", "show", a, ob["id"])
    proposed = [x for x in pending["attempt_records"] if x["status"] == "proposed"]
    assert proposed and proposed[0]["source"] == "ai_suggestion"
    accepted = rtic(
        home,
        "obligation",
        "accept-proposal",
        a,
        prop["attempt_id"],
        "--expected-version",
        str(pending["row_version"]),
    )
    assert accepted["outcome"] == "inconclusive" and accepted["review"] == "unreviewed"
    assert rtic(home, "proposal", "list", a) == []


def test_cli_retests_and_accepted_risk(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    har = str(Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "web-a.har")
    rtic(home, "import", "file", a, har)
    rtic(home, "pack", "install", "web-api")
    rtic(home, "plan", a)
    o = rtic(home, "obligation", "list", a, "--state", "open", "--limit", "1")["items"][0]
    ev = rtic(home, "inventory", "show", a, o["subject_id"])["evidence"][0]
    version = ("--expected-version", str(o["row_version"]))
    done = rtic(
        home, "obligation", "attempt", a, o["id"], "issue_observed", "--summary", "s",
        "--evidence", ev, *version,
    )  # fmt: skip
    version = ("--expected-version", str(done["row_version"]))
    rtic(home, "obligation", "review", a, o["id"], "accepted", *version)
    attempt = done["deciding_attempt_id"]
    f = rtic(
        home, "finding", "create", a, "--title", "Found", "--attempt", attempt, "--evidence", ev
    )
    version = ("--expected-version", str(f["row_version"]))
    rtic(home, "finding", "review", a, f["id"], "confirmed", *version)
    assert rtic(home, "finding", "retests", a)["counts"]["not_retested"] == 1
    day = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    risk = ("finding", "accept-risk", a, f["id"], "--owner", "Head of IT", "--reason", "later")
    assert rtic(home, *risk, "--until", day)["since"]["risk"]["until"] == day
    code, refused = rtic(home, *risk, "--until", "soon", check=False)
    assert code != 0 and "until" in json.dumps(refused)
    assert rtic(home, *risk, "--until", day, actor="agent:bot", check=False)[0] == 4
    ended = rtic(home, "finding", "end-risk", a, f["id"], "--note", "fixed")
    assert ended["since"]["risk"] is None


def test_cli_checklist(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    har = str(Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "web-a.har")
    rtic(home, "import", "file", a, har)
    assert rtic(home, "checklist", a)["not_planned"] == 97
    rtic(home, "pack", "install", "wstg")
    assert rtic(home, "plan", a, "--pack", "wstg")["created"] >= 97
    assert rtic(home, "checklist", a, "wstg")["not_planned"] == 0
    assert rtic(home, "checklist", a, "nothing", check=False)[0] != 0


def test_cli_export_restore_and_backup(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    har = str(Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "web-a.har")
    rtic(home, "import", "file", a, har)
    rtic(home, "pack", "install", "web-api")
    rtic(home, "plan", a)
    archive_path = tmp_path / "a.rticx"
    rtic(home, "export", a, "--output", str(archive_path))
    rtic(home, "--workspace", "restored", "init")
    report = rtic(
        home, "--workspace", "restored", "restore", str(archive_path), actor="human:restorer"
    )
    assert report["verified"] and report["engagement_id"] == a
    before = rtic(home, "coverage", a)
    after = rtic(home, "--workspace", "restored", "coverage", a, actor="human:restorer")
    assert before["counts"] == after["counts"] and before["applicable"] == after["applicable"]
    rtic(home, "backup", "--output", str(tmp_path / "bk"))
    restored = rtic(home, "--workspace", "frombackup", "restore-backup", str(tmp_path / "bk"))
    assert restored["verified"]
    assert rtic(home, "--workspace", "frombackup", "engagement", "show", a)["id"] == a


def test_cli_openapi_and_burp_imports(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    fx = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
    spec = rtic(home, "import", "file", a, str(fx / "api-a.openapi.yaml"), "--format", "openapi")
    assert (spec["accepted"], spec["quarantined"]) == (8, 1)
    code, payload = rtic(
        home,
        "import",
        "file",
        a,
        str(fx / "api-b.swagger.json"),
        "--format",
        "openapi",
        check=False,
    )
    assert code != 0 and "base URL" in json.dumps(payload)
    legacy = rtic(
        home,
        "import",
        "file",
        a,
        str(fx / "api-b.swagger.json"),
        "--format",
        "openapi",
        "--base-url",
        "https://legacy.example.test",
    )
    assert legacy["accepted"] == 3
    burp = rtic(home, "import", "file", a, str(fx / "web-a.burp.xml"), "--format", "burp")
    assert burp["rejected"] == 2 and burp["accepted"] == 10
    ops = rtic(home, "inventory", "operations", a, "--limit", "200")["items"]
    declared_only = [o for o in ops if o["declared_count"] and not o["observation_count"]]
    both = [o for o in ops if o["declared_count"] and o["observation_count"]]
    assert declared_only and both
    code, _ = rtic(
        home,
        "import",
        "file",
        a,
        str(fx / "web-a.burp.xml"),
        "--format",
        "burp",
        "--base-url",
        "https://x.example.test",
        check=False,
    )
    assert code != 0


def test_cli_watch_once(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["*.example.test"], ["admin.example.test"])
    fx = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
    folder = tmp_path / "drop"
    folder.mkdir()
    for name in ("web-a.har", "web-a.burp.xml", "api-a.openapi.yaml"):
        (folder / name).write_bytes((fx / name).read_bytes())
    (folder / "readme.txt").write_text("ignored")
    env = {**os.environ, "RTIC_HOME": str(home), "RTIC_ACTOR": "human:alice"}
    proc = subprocess.run(
        [
            sys.executable,
            str(GUARDED),
            "--json",
            "watch",
            a,
            str(folder),
            "--once",
            "--settle",
            "0",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(x) for x in proc.stdout.splitlines() if x.strip()]
    status = {x["file"]: x["status"] for x in lines}
    assert status == {
        "api-a.openapi.yaml": "imported",
        "readme.txt": "skipped",
        "web-a.burp.xml": "imported",
        "web-a.har": "imported",
    }
    assert len(rtic(home, "import", "list", a)) == 3


def rtic_text(home: Path, *args: str) -> str:
    env = {**os.environ, "RTIC_HOME": str(home), "RTIC_ACTOR": "human:alice", "COLUMNS": "400"}
    env.pop("RTIC_WORKSPACE", None)
    proc = subprocess.run(
        [sys.executable, str(GUARDED), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_cli_text_output_names_directory_objects(tmp_path: Path) -> None:
    home = tmp_path / "home"
    a, _ = _setup(home)
    _approve_scope(home, a, ["corp.example.test", "*.corp.example.test"], [])
    users = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic" / "ad-corp.users.json"
    rtic(home, "import", "file", a, str(users), "--format", "sharphound")
    rtic(home, "pack", "install", "active-directory")
    planned = rtic_text(home, "plan", a, "--pack", "active-directory")
    assert "entities 6" in " ".join(planned.split())
    listed = rtic_text(home, "obligation", "list", a, "--limit", "5")
    assert "CORP.EXAMPLE.TEST" in listed and "None" not in listed
    ents = rtic(home, "inventory", "entities", a)["items"]
    assert len(ents) == 6
    assert "SVC_SQL@CORP.EXAMPLE.TEST" in rtic_text(home, "inventory", "entities", a)
