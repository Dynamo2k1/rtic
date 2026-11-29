"""No source, test, doc or fixture file is matched by .gitignore (wheels are built from git).

Regression: an unanchored `evidence/` pattern in .gitignore silently kept src/rtic/evidence out of
every commit from Phase 2 to Phase 7; only the clean-install check caught it.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TRACKED_DIRS = ("src", "tests", "docs", "scripts", "fixtures")
SKIP_PARTS = {"__pycache__", "node_modules", "artifacts", ".hypothesis"}


@pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(), reason="needs a git checkout"
)
def test_no_project_file_is_git_ignored() -> None:
    files = [
        p
        for d in TRACKED_DIRS
        for p in (ROOT / d).rglob("*")
        if p.is_file()
        and not SKIP_PARTS.intersection(p.relative_to(ROOT).parts)
        and not p.name.endswith((".pyc", ".pyo"))
    ]
    rel = [str(p.relative_to(ROOT)) for p in files]
    ignored = subprocess.run(
        ["git", "check-ignore", "--no-index", "--stdin"],
        input="\n".join(rel),
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    ).stdout.split()
    assert ignored == [], f"ignored by .gitignore: {ignored}"


def test_version_strings_agree() -> None:
    import tomllib

    import rtic

    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["version"] == rtic.__version__
