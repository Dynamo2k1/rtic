"""Sorted lists read page by page. The cursor is the ID of the last row shown."""

from __future__ import annotations

from rtic.errors import ValidationFailed


def order(sort: str | None, keys: dict[str, str], default: str) -> tuple[str, bool]:
    """The SQL expression for ``sort`` ("key", or "-key" for descending) and its direction.

    ``keys`` maps the allowed names to constant expressions that are never NULL: nothing of
    the input reaches the SQL text.
    """
    name = sort or default
    descending = name.startswith("-")
    expression = keys.get(name.removeprefix("-"))
    if expression is None:
        raise ValidationFailed("unknown sort", supported=sorted(keys))
    return expression, descending


def clauses(expression: str, descending: bool, row_id: str, source: str) -> tuple[str, str]:
    """(condition for "after this row" with two bound values: row ID, engagement ID; ORDER BY).

    ``source`` is the FROM part of the list, so that the position is computed like the rows.
    """
    table = row_id.partition(".")[0]
    after = (
        f"({expression}, {row_id}) {'<' if descending else '>'} (SELECT {expression}, {row_id}"
        f" {source} WHERE {row_id} = ? AND {table}.engagement_id = ?)"
    )
    way = " DESC" if descending else ""
    return after, f" ORDER BY {expression}{way}, {row_id}{way}"
