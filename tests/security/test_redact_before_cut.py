"""Long scanner texts are redacted first and cut afterwards: half a secret looks like none."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import scanner_results as sr

FIX = Path(__file__).parents[2] / "fixtures" / "synthetic"
KEY = "AKIA" + "SYNTHETICKEY0001"  # 20 characters: only the whole key is recognized

SYNOPSIS = "An outdated program is installed.\n\n"  # stands before the Nessus description


def across(limit: int) -> str:
    """Plain words, then one key that lies across the place where the text would be cut."""
    return ("word " * limit)[: limit - 11] + " " + KEY + " end"


def nuclei(field: str, text: str) -> str:
    row = json.loads((FIX / "nuclei-a.jsonl").read_text().splitlines()[0])
    row["info"][field] = text
    return json.dumps(row)


def prowler(field: str, text: str) -> str:
    rows: list[dict[str, Any]] = json.loads((FIX / "prowler-a.ocsf.json").read_text())
    for r in rows:
        if field == "title":
            r["finding_info"]["title"] = text
        elif field == "desc":
            r["remediation"] = {"desc": text}
        else:
            r[field] = text
    return json.dumps(rows)


def nessus(field: str, text: str) -> str:
    raw = (FIX / "nessus-a.nessus").read_text()
    if field == "pluginName":
        return raw.replace("Synthetic: outdated file server", escape(text))
    return raw.replace(f"<{field}>", f"<{field}>{escape(text)} ")


@pytest.mark.parametrize(
    ("tool", "build", "field", "limit"),
    [
        ("nuclei", nuclei, "name", 300),
        ("nuclei", nuclei, "description", 4000),
        ("nuclei", nuclei, "remediation", 4000),
        ("nuclei", nuclei, "impact", 4000),
        ("prowler", prowler, "title", 300),
        ("prowler", prowler, "message", 4000),
        ("prowler", prowler, "risk_details", 4000),
        ("prowler", prowler, "desc", 4000),
        ("nessus", nessus, "pluginName", 300),
        ("nessus", nessus, "description", 4000 - len(SYNOPSIS)),
        ("nessus", nessus, "solution", 4000),
    ],
)
def test_a_secret_across_the_cut_is_redacted(
    tmp_path: Path, tool: str, build: Any, field: str, limit: int
) -> None:
    from rtic.application import scope as scope_svc

    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    scope_svc.create_draft(c, eng.id, scope_svc.DraftFields(source_ref="doc"))
    for kind, value in (
        ("host", "app.example.test"),
        ("cidr", "192.0.2.0/24"),
        ("asset_id", "aws:111122223333"),
    ):
        rule = scope_svc.AddRule(effect="include", kind=kind, value=value)  # type: ignore[arg-type]
        scope_svc.add_rule(c, eng.id, rule)
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)
    p = tmp_path / "scan"
    p.write_text(build(field, across(limit)))
    imp.import_file(c, eng.id, p, adapter=tool)
    assert sr.list_results(c, eng.id)["items"]
    dump = "\n".join(c.conn.iterdump())
    assert KEY[:5] not in dump
    assert "word word" in dump
