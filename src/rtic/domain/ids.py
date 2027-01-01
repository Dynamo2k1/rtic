"""Opaque, prefixed, time-sortable identifiers (ADR-0003)."""

from __future__ import annotations

import re
import secrets
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

PREFIXES = frozenset(
    {
        "wsp",  # workspace
        "act",  # actor
        "prg",  # program
        "eng",  # engagement
        "scv",  # scope version
        "scr",  # scope rule
        "aud",  # audit event
        "req",  # request id
        "rsk",  # accepted risk of a finding
        "viw",  # saved view of a list
        "imp",  # import batch
        "src",  # source record
        "evd",  # evidence artifact
        "ast",  # asset
        "ifc",  # interface
        "ent",  # entity (directory object or cloud resource)
        "opr",  # operation
        "prm",  # parameter
        "rel",  # relationship
        "pck",  # installed control pack
        "ctl",  # control template
        "ctx",  # assessment context
        "obl",  # assessment obligation
        "att",  # attempt
        "fnd",  # finding
        "prp",  # proposal (observation, review note, obligation proposal)
        "ver",  # subject version (observed state of an asset or operation)
        "chg",  # change record (why a conclusion became stale)
        "res",  # scanner result (what a tool reported; not a finding)
        "tsk",  # review task (leased coordination record)
    }
)

ID_RE = re.compile(r"^(?P<prefix>[a-z]{2,4})_(?P<body>[0-9A-HJKMNP-TV-Z]{26})$")


def _encode(value: int, length: int) -> str:
    chars = []
    for _ in range(length):
        chars.append(_CROCKFORD[value & 0x1F])
        value >>= 5
    return "".join(reversed(chars))


def new_id(prefix: str) -> str:
    """Return ``<prefix>_<26 chars>``: 48-bit ms timestamp plus 80 random bits."""
    if prefix not in PREFIXES:
        raise ValueError(f"unknown id prefix: {prefix!r}")
    ts = int(time.time() * 1000) & ((1 << 48) - 1)
    rnd = secrets.randbits(80)
    return f"{prefix}_{_encode((ts << 80) | rnd, 26)}"


def is_id(value: str, prefix: str | None = None) -> bool:
    m = ID_RE.match(value)
    if not m:
        return False
    return prefix is None or m.group("prefix") == prefix
