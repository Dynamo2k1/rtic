from __future__ import annotations

import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rtic.ingestion.base import AdapterError, HttpObservation, RejectedRow, detect_graphql
from rtic.ingestion.har import HarAdapter
from rtic.ingestion.inventory import InventoryAdapter

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "synthetic"


def test_har_fixture_parses() -> None:
    results = list(HarAdapter().parse((FIXTURES / "web-a.har").read_bytes()))
    assert len(results) == 17
    rejected = [r for r in results if isinstance(r, RejectedRow)]
    assert [r.index for r in rejected] == [14, 15, 16]
    obs = [r for r in results if isinstance(r, HttpObservation)]
    assert all(len(o.original_sha256) == 64 for o in obs)
    assert len({o.source_key for o in obs}) == len(obs)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('{"query": "query A { x }"}', [("query", "A")]),
        ('{"query": "mutation { x }", "operationName": "M"}', [("mutation", "M")]),
        ('{"query": "{ me { id } }"}', [("query", None)]),
        ('{"query": "subscription S { x }"}', [("subscription", "S")]),
        (
            '[{"query": "query A { x }"}, {"query": "query B { y }"}]',
            [("query", "A"), ("query", "B")],
        ),
        ('{"query": "fragment F on T { x }"}', [(None, None)]),
        ('{"operationName": "bad name!", "query": "query { x }"}', [("query", None)]),
        ('{"not": "graphql"}', []),
    ],
)
def test_graphql_detection(body: str, expected: list[tuple[str | None, str | None]]) -> None:
    ops = detect_graphql("/graphql", [], body, "application/json")
    assert [(o.operation_type, o.operation_name) for o in ops] == expected


def test_graphql_get_query() -> None:
    ops = detect_graphql("/graphql", [("query", "query Q { a }")], None, None)
    assert [(o.operation_type, o.operation_name) for o in ops] == [("query", "Q")]
    assert detect_graphql("/search", [("query", "shoes")], None, None) == ()


@pytest.mark.parametrize(
    "data", [b"", b"[]", b'{"log": []}', b'{"log": {"entries": {}}}', b"\xff", b"[" * 100_000]
)
def test_har_whole_file_errors(data: bytes) -> None:
    with pytest.raises(AdapterError):
        list(HarAdapter().parse(data))


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=30),
        lambda children: (
            st.lists(children, max_size=4)
            | st.dictionaries(
                st.sampled_from(
                    [
                        "request",
                        "response",
                        "method",
                        "url",
                        "headers",
                        "postData",
                        "text",
                        "mimeType",
                        "name",
                        "value",
                        "status",
                        "content",
                        "redirectURL",
                        "startedDateTime",
                    ]
                ),
                children,
                max_size=6,
            )
        ),
        max_leaves=25,
    )
)
@settings(max_examples=300)
def test_har_entries_never_crash(entry: object) -> None:
    data = json.dumps({"log": {"entries": [entry]}}).encode()
    for r in HarAdapter().parse(data):
        assert isinstance(r, (HttpObservation, RejectedRow))


def test_inventory_csv_requires_url_column() -> None:
    with pytest.raises(AdapterError):
        list(InventoryAdapter("csv").parse(b"host,port\na,1\n"))


def test_inventory_json_shapes() -> None:
    rows = list(
        InventoryAdapter("json").parse(b'{"items": [{"url": "https://a.example.test/"}, 5]}')
    )
    assert isinstance(rows[0], HttpObservation) and rows[0].method == "GET"
    assert isinstance(rows[1], RejectedRow)
