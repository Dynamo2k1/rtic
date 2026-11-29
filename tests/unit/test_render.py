"""Report rendering safety: CSV formula injection and Markdown escaping."""

from __future__ import annotations

import csv
import io

from hypothesis import given
from hypothesis import strategies as st

from rtic.reporting.render import csv_cell, md_cell, md_code, md_text, to_csv

PAYLOADS = [
    '=HYPERLINK("http://evil.test","x")',
    "+1+cmd|' /C calc'!A0",
    "-2+3",
    "@SUM(A1:A2)",
    "\t=1",
    "\r=1",
    "  =1",
    "\u00a0=1",
]


def test_formula_payloads_are_neutralized() -> None:
    for p in PAYLOADS:
        assert csv_cell(p).startswith("'"), p
    assert csv_cell("plain") == "plain"
    assert csv_cell(-5) == -5 and csv_cell(2.5) == 2.5  # real numbers stay numbers
    assert csv_cell(None) == "" and csv_cell(True) == "true"


@given(st.text(max_size=200))
def test_no_cell_can_start_a_formula(value: str) -> None:
    out = csv_cell(value)
    assert isinstance(out, str)
    assert not out.lstrip(" \u00a0").startswith(("=", "+", "-", "@", "\t", "\r", "\n"))


@given(st.lists(st.lists(st.text(max_size=50), min_size=3, max_size=3), max_size=10))
def test_csv_round_trips_through_a_parser(rows: list[list[str]]) -> None:
    text = to_csv(["a", "b", "c"], rows)
    parsed = list(csv.reader(io.StringIO(text, newline="")))
    assert parsed[0] == ["a", "b", "c"] and len(parsed) == len(rows) + 1
    for want, got in zip(rows, parsed[1:], strict=True):
        assert got == [str(csv_cell(v)) for v in want]


def test_markdown_text_cannot_create_links_html_or_structure() -> None:
    evil = "[click](http://evil.test) ![img](http://evil.test/x.png) <script>alert(1)</script>"
    out = md_text(evil)
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "](" not in out.replace("\\](", "").replace("\\]\\(", "")
    assert md_text("# heading").startswith("\\#")
    assert md_text("1. item").startswith("1\\.")
    assert md_text("> quote").startswith("&gt;")
    assert "\\|" in md_cell("a | b") and "\n" not in md_cell("a\nb")


@given(st.text(max_size=100))
def test_code_span_holds_any_text(value: str) -> None:
    out = md_code(value)
    if not " ".join(value.split()):
        assert out == ""
        return
    fence_len = len(out) - len(out.lstrip("`"))
    inner = out[fence_len:-fence_len]
    assert "`" * fence_len not in inner  # the fence cannot be closed early
    assert "|" not in inner.replace("\\|", "")  # cannot break a table row
    assert "\n" not in out
