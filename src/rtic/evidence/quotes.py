"""Does a quote stand in stored evidence?

This compares text and nothing more. "matched" means that the words are there. It does not mean
that they show a problem, and it is never worded as "verified". Whitespace is ignored, because
people and models wrap lines; everything else, letter case included, has to be the same.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any, Literal

from rtic.evidence.redaction import MARKER_RE

QuoteCheck = Literal["matched", "not_found", "not_checked"]
MIN_QUOTE = 8  # shorter text, such as "200", stands in almost any evidence
MAX_QUOTE = 2000

_SPACE = re.compile(r"\s+")


def _squeeze(text: str) -> str:
    return _SPACE.sub("", text)


def _pieces(value: Any) -> Iterator[str]:
    """Each value as a person would copy it. Pieces stay apart, so that a quote cannot match
    across two values that do not stand together."""
    if isinstance(value, dict):
        if isinstance(value.get("method"), str) and isinstance(value.get("url"), str):
            yield f"{value['method']} {value['url']}"
        for key, item in value.items():
            if isinstance(item, (str, int, float)):
                yield f"{key}: {item if isinstance(item, str) else json.dumps(item)}"
            yield from _pieces(item)
    elif isinstance(value, list):
        if len(value) == 2 and all(isinstance(x, str) for x in value):
            yield f"{value[0]}: {value[1]}"  # a header
        for item in value:
            yield from _pieces(item)
    elif isinstance(value, str):
        yield value


def check_quote(quote: str, content: str, *, truncated: bool) -> QuoteCheck:
    """Look for ``quote`` in the redacted ``content`` of one evidence artifact."""
    wanted = _squeeze(quote)
    try:
        data = json.loads(content)
    except ValueError:
        pieces = [content]
    else:
        if isinstance(data, dict):
            data.pop("_notice", None)  # RTIC's own words
        pieces = [json.dumps(data, ensure_ascii=False), *_pieces(data)]
    if wanted and any(wanted in _squeeze(p) for p in pieces):
        return "matched"
    if truncated:
        return "not_checked"  # the words may stand in the part that was cut off
    # The same secret can carry another marker in the evidence. The words around it must be there.
    words = [_squeeze(w) for w in MARKER_RE.split(quote)]
    if len(words) > 1:
        around = re.compile(MARKER_RE.pattern.join(re.escape(w) for w in words))
        if any(around.search(_squeeze(p)) for p in pieces):
            return "not_checked"
    return "not_found"
