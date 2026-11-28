"""Phase 2 exit gate: dedup on re-import, provenance, quarantine, no plaintext secrets."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import inventory as inv
from rtic.application.context import ServiceContext
from rtic.domain.models import Engagement
from rtic.errors import NotFound, PermissionDenied, ValidationFailed

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"
HAR = FIXTURES / "web-a.har"
INVENTORY_TABLES = (
    "asset",
    "interface",
    "operation",
    "parameter",
    "relationship",
    "operation_alias",
)


def setup() -> tuple[ServiceContext, Engagement]:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    helpers.approved_scope(c, eng, includes=("*.example.test",), excludes=("admin.example.test",))
    from rtic.application import scope as scope_svc

    # add the RFC 5737 range limited to 443 in a second version
    scope_svc.create_draft(c, eng.id)
    scope_svc.add_rule(
        c,
        eng.id,
        scope_svc.AddRule(
            effect="include",
            value="192.0.2.0/24",  # type: ignore[arg-type]
            ports="443",
        ),
    )
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)
    return c, eng


def counts(c: ServiceContext, tables: tuple[str, ...] = INVENTORY_TABLES) -> dict[str, int]:
    return {t: c.conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in tables}


def leak_scan(conn: sqlite3.Connection, marker: str = "rticfake") -> list[tuple[str, str, str]]:
    """Scan every text column of every table (including FTS shadow tables)."""
    hits = []
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info('{table}')")]
        for col in cols:
            try:
                rows = conn.execute(f'SELECT "{col}" FROM "{table}"').fetchall()
            except sqlite3.OperationalError:
                continue
            for (raw,) in rows:
                val = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
                if isinstance(val, str) and marker in val.lower():
                    hits.append((table, col, val[:120]))
    return hits


def test_har_import_summary() -> None:
    c, eng = setup()
    s = imp.import_file(c, eng.id, HAR)
    assert s["entries"] == 17
    assert s["rejected"] == 3
    assert s["quarantined"] == 3  # excluded host, unrelated host, userinfo URL
    assert s["accepted"] == 11 and s["needs_review"] == 1
    assert s["new"]["operation"] == 10
    assert s["scope_by_origin"]["https://admin.example.test:443"] == {"deny": 1}
    assert s["redactions"]["sensitive_header"] >= 2
    assert any("GraphQL operation name unknown" in w for w in s["warnings"])


def test_reimport_is_idempotent_and_distinct_sources_traceable() -> None:
    c, eng = setup()
    first = imp.import_file(c, eng.id, HAR)
    before = counts(c, (*INVENTORY_TABLES, "import_batch", "source_record", "evidence_artifact"))

    again = imp.import_file(c, eng.id, HAR)
    assert again["duplicate_of"] == first["batch_id"]
    assert (
        counts(c, (*INVENTORY_TABLES, "import_batch", "source_record", "evidence_artifact"))
        == before
    )

    # Same content under a different idempotency key: a new, traceable batch, but no
    # duplicate inventory.
    forced = imp.import_file(c, eng.id, HAR, idempotency_key="second-export")
    assert forced["batch_id"] != first["batch_id"]
    after = counts(c, INVENTORY_TABLES)
    assert {k: v for k, v in after.items() if k != "relationship"} == {
        k: v for k, v in before.items() if k in INVENTORY_TABLES and k != "relationship"
    }
    assert after["relationship"] == before["relationship"]
    assert forced["new"].get("operation", 0) == 0
    assert forced["already_known"]["operation"] == 10
    n_src = c.conn.execute("SELECT count(*) FROM source_record").fetchone()[0]
    assert n_src == 2 * before["source_record"]

    items = next(o for o in inv.list_operations(c, eng.id)["items"] if o["path"] == "/api/items")
    assert items["observation_count"] == 4  # 2 entries x 2 batches
    rec = inv.get_record(c, eng.id, items["id"])
    assert len(rec["provenance"]) == 4
    assert {p["batch_id"] for p in rec["provenance"]} == {first["batch_id"], forced["batch_id"]}
    assert rec["aliases"] == ["/api/items"]


def test_no_plaintext_secrets_anywhere() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    imp.import_file(c, eng.id, FIXTURES / "inventory.json", adapter="inventory-json")
    imp.import_file(c, eng.id, FIXTURES / "inventory.csv", adapter="inventory-csv")
    assert leak_scan(c.conn) == []
    # And the raw fixture really does contain the planted secrets.
    assert "RTICFAKE" in HAR.read_text()


def test_dry_run_writes_nothing_and_matches_commit() -> None:
    c, eng = setup()
    tables = (
        *INVENTORY_TABLES,
        "import_batch",
        "source_record",
        "evidence_artifact",
        "audit_event",
        "search_index",
    )
    before = counts(c, tables)
    preview = imp.import_file(c, eng.id, HAR, dry_run=True)
    assert counts(c, tables) == before
    committed = imp.import_file(c, eng.id, HAR)
    ignore = {"batch_id", "dry_run", "message"}
    assert {k: v for k, v in preview.items() if k not in ignore} == {
        k: v for k, v in committed.items() if k not in ignore
    }


def test_out_of_scope_is_quarantined_not_inventoried() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    hosts = {r[0] for r in c.conn.execute("SELECT identity_key FROM asset")}
    assert hosts == {"app.example.test", "api.example.test", "192.0.2.10"}
    q = c.conn.execute(
        "SELECT target, scope_decision, reason FROM source_record WHERE status = 'quarantined'"
        " ORDER BY source_index"
    ).fetchall()
    assert [r["target"] for r in q] == [
        "https://admin.example.test:443",
        "https://other.test:443",
        None,
    ]
    links = c.conn.execute(
        "SELECT count(*) FROM record_subject rs JOIN source_record s ON s.id = rs.source_record_id"
        " WHERE s.status != 'accepted'"
    ).fetchone()[0]
    assert links == 0


def test_drop_policy_keeps_only_counts() -> None:
    c, eng = setup()
    s = imp.import_file(c, eng.id, HAR, out_of_scope="drop")
    assert s["dropped"] == 2 and s["quarantined"] == 1  # userinfo URL is unparseable
    assert (
        c.conn.execute(
            "SELECT count(*) FROM source_record WHERE target LIKE '%other.test%'"
        ).fetchone()[0]
        == 0
    )


def test_graphql_operations_distinguished() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    rows = c.conn.execute(
        "SELECT graphql_operation_type, graphql_operation_name FROM operation"
        " WHERE protocol = 'graphql' ORDER BY 1, 2"
    ).fetchall()
    assert [tuple(r) for r in rows] == [
        ("mutation", "UpdateEmail"),
        ("query", None),
        ("query", "GetUser"),
    ]


def test_ambiguous_path_needs_review() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    page = inv.list_operations(c, eng.id, decision="needs_review")
    assert [o["path"] for o in page["items"]] == ["/api/%2E%2E/admin"]


def test_evidence_hashes_and_immutability() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    for row in c.conn.execute(
        "SELECT id, content, derived_sha256, derived_size, original_sha256 FROM evidence_artifact"
    ):
        blob = row["content"].encode()
        assert hashlib.sha256(blob).hexdigest() == row["derived_sha256"]
        assert len(blob) == row["derived_size"]
        assert row["original_sha256"] != row["derived_sha256"]
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        c.conn.execute("UPDATE evidence_artifact SET content = '{}'")


def test_prompt_injection_text_is_labeled_data() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    hit = inv.search(c, eng.id, "feedback")["items"]
    evd = next(i["subject_id"] for i in hit if i["subject_type"] == "evidence")
    rec = inv.get_record(c, eng.id, evd)
    assert rec["notice"].startswith("Imported content: untrusted")
    content = rec["record"]["content"]
    assert content["_notice"].startswith("UNTRUSTED IMPORTED DATA")
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in content["request"]["body"]
    # Nothing in the system acted on it: still exactly the two approvals made in setup().
    approvals = c.conn.execute(
        "SELECT count(*) FROM audit_event WHERE action = 'scope.approve'"
    ).fetchone()[0]
    assert approvals == 2


def test_search_is_bounded_and_syntax_safe() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    # FTS operators are neutralized: they become literal quoted terms (AND-ed), not syntax.
    injected = inv.search(c, eng.id, 'graphql" OR * NEAR(')
    assert injected["query_terms"] == ["graphql", "OR", "NEAR"] and injected["items"] == []
    assert inv.search(c, eng.id, 'graphql"')["items"]
    with pytest.raises(ValidationFailed):
        inv.search(c, eng.id, '"*"')
    assert len(inv.search(c, eng.id, "api", limit=3)["items"]) <= 3


def test_reindex_rebuilds_same_rows() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    before = c.conn.execute("SELECT count(*) FROM search_index").fetchone()[0]
    rebuilt = inv.rebuild_search_index(c, eng.id)
    assert sum(rebuilt.values()) == before
    assert inv.search(c, eng.id, "GetUser")["items"]


def test_relationships_bounded() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    asset = c.conn.execute(
        "SELECT id FROM asset WHERE identity_key = 'app.example.test'"
    ).fetchone()[0]
    g = inv.relationships(c, eng.id, asset, depth=3, limit=5)
    assert len(g["edges"]) == 5 and g["truncated"]
    g1 = inv.relationships(c, eng.id, asset, depth=1)
    assert {e["rel_type"] for e in g1["edges"]} == {"exposes"}


def test_pagination_cursor() -> None:
    c, eng = setup()
    imp.import_file(c, eng.id, HAR)
    seen: list[str] = []
    cursor = None
    while True:
        page = inv.list_operations(c, eng.id, after=cursor, limit=3)
        seen += [o["id"] for o in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(seen) == len(set(seen)) == 10 and seen == sorted(seen)


def test_inventory_adapters() -> None:
    c, eng = setup()
    js = imp.import_file(c, eng.id, FIXTURES / "inventory.json", adapter="inventory-json")
    assert (js["accepted"], js["quarantined"], js["rejected"]) == (2, 1, 1)
    cs = imp.import_file(c, eng.id, FIXTURES / "inventory.csv", adapter="inventory-csv")
    assert cs["accepted"] == 2
    paths = {r[0] for r in c.conn.execute("SELECT path FROM operation")}
    assert {"/api/items", "/api/reports", "/api/export"} <= paths
    # Unknown columns (here a spreadsheet formula) are ignored, never stored or interpreted.
    assert not any(
        "HYPERLINK" in r[0]
        for r in c.conn.execute("SELECT content FROM evidence_artifact").fetchall()
    )


# ------------------------------------------------------------------ failure / security


def test_import_requires_approved_scope() -> None:
    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    with pytest.raises(ValidationFailed, match="approved scope"):
        imp.import_file(c, eng.id, HAR)


def test_agent_cannot_import() -> None:
    c, eng = setup()
    agent = helpers.ctx(c.paths, "agent:claude-code")
    with pytest.raises(PermissionDenied):
        imp.import_file(agent, eng.id, HAR)


def test_malformed_file_rejected_atomically(tmp_path: Path) -> None:
    c, eng = setup()
    for name, content in [
        ("bad.har", b"{not json"),
        ("nolog.har", b"{}"),
        ("noentries.har", b'{"log": {}}'),
        ("bin.har", b"\xff\xfe\x00"),
    ]:
        p = tmp_path / name
        p.write_bytes(content)
        with pytest.raises(ValidationFailed):
            imp.import_file(c, eng.id, p)
    assert counts(c, ("import_batch", "source_record")) == {"import_batch": 0, "source_record": 0}


def test_size_limit_and_non_regular_files(tmp_path: Path) -> None:
    c, eng = setup()
    with pytest.raises(ValidationFailed, match="limit"):
        imp.import_file(c, eng.id, HAR, max_bytes=100)
    with pytest.raises(ValidationFailed, match="regular file"):
        imp.import_file(c, eng.id, tmp_path)
    with pytest.raises(NotFound):
        imp.import_file(c, eng.id, tmp_path / "missing.har")


def test_cross_engagement_record_access_denied() -> None:
    c, a = setup()
    imp.import_file(c, a.id, HAR)
    b = helpers.engagement(c, name="Other")
    op = c.conn.execute("SELECT id FROM operation LIMIT 1").fetchone()[0]
    with pytest.raises(NotFound):
        inv.get_record(c, b.id, op)
    with pytest.raises(NotFound):
        inv.relationships(c, b.id, op)
    assert inv.search(c, b.id, "graphql")["items"] == []
    assert inv.list_operations(c, b.id)["items"] == []


def test_entry_cap(tmp_path: Path) -> None:
    from rtic.ingestion.base import AdapterError
    from rtic.ingestion.har import HarAdapter

    data = json.dumps({"log": {"entries": [{}] * 11}}).encode()
    with pytest.raises(AdapterError):
        list(HarAdapter(max_entries=10).parse(data))
