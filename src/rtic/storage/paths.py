"""Workspace location on disk. Private engagement data never lives in the repository."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from rtic.errors import WorkspaceError

WORKSPACE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
DEFAULT_WORKSPACE = "default"


def rtic_home() -> Path:
    env = os.environ.get("RTIC_HOME")
    if env:
        return Path(env).expanduser().resolve()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    return (base / "rtic").resolve()


@dataclass(frozen=True)
class WorkspacePaths:
    name: str
    root: Path

    @property
    def db(self) -> Path:
        return self.root / "rtic.db"

    @property
    def evidence(self) -> Path:
        return self.root / "evidence"


def workspace_paths(name: str | None = None) -> WorkspacePaths:
    name = name or os.environ.get("RTIC_WORKSPACE") or DEFAULT_WORKSPACE
    if not WORKSPACE_NAME_RE.match(name):
        raise WorkspaceError(
            "workspace names must be 1-64 chars of lowercase letters, digits, '-' or '_'",
            name=name[:80],
        )
    return WorkspacePaths(name=name, root=rtic_home() / "workspaces" / name)


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.chmod(0o700)
    except OSError as exc:  # pragma: no cover - platform specific
        raise WorkspaceError(f"cannot restrict permissions on {path}") from exc
