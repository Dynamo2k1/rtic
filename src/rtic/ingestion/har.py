"""HAR (HTTP Archive) adapter.

Targets the commonly emitted HAR 1.2 structure (`log.entries[].request/response`). The original
spec page could not be fetched during research (docs/RESEARCH.md), so compatibility is verified
only against fixtures, and unknown fields are ignored rather than guessed.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    MAX_BODY_CHARS,
    AdapterError,
    AdapterInfo,
    HttpObservation,
    ParseResult,
    RejectedRow,
    canonical_sha256,
    detect_graphql,
    valid_method,
)

INFO = AdapterInfo(
    name="har",
    version="1",
    formats=("HAR JSON (.har)",),
    supported_versions="HAR 1.1/1.2 structure as exported by common browsers and proxies",
    provenance_fields=("log.creator.name", "log.creator.version", "entries[].startedDateTime"),
    redaction="headers, cookies, query and body fields per redaction policy; response bodies are "
    "hashed and never stored",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} entries",
    limitations=(
        "whole file is parsed in memory (bounded by the size cap)",
        "response bodies are not retained; only size and SHA-256 are recorded",
        "paths are kept exactly as observed; no automatic route templating",
        "HAR 1.2 specification text not re-verified (see docs/RESEARCH.md)",
    ),
    observes_exchanges=True,
)


def _pairs(value: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(value, list):
        for item in value[:1000]:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                v = item.get("value", "")
                out.append((item["name"][:512], v if isinstance(v, str) else str(v)))
    return out


def _header(headers: list[tuple[str, str]], name: str) -> str | None:
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


class HarAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries

    def parse(self, data: bytes) -> Iterator[ParseResult]:
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except UnicodeDecodeError as exc:
            raise AdapterError("HAR file is not valid UTF-8") from exc
        except (json.JSONDecodeError, RecursionError) as exc:
            raise AdapterError(f"HAR file is not valid JSON ({type(exc).__name__})") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("log"), dict):
            raise AdapterError("not a HAR document: missing top-level 'log' object")
        entries = doc["log"].get("entries")
        if not isinstance(entries, list):
            raise AdapterError("not a HAR document: 'log.entries' must be a list")
        if len(entries) > self.max_entries:
            raise AdapterError(f"HAR has {len(entries)} entries; limit is {self.max_entries}")
        for index, entry in enumerate(entries):
            yield self._entry(index, entry)

    def _entry(self, index: int, entry: Any) -> ParseResult:
        if not isinstance(entry, dict):
            return RejectedRow(index, "entry is not an object")
        req = entry.get("request")
        if not isinstance(req, dict):
            return RejectedRow(index, "entry has no request object")
        method = valid_method(req.get("method"))
        if method is None:
            return RejectedRow(index, "missing or invalid request method")
        url = req.get("url")
        if not isinstance(url, str) or "://" not in url or len(url) > 16_384:
            return RejectedRow(index, "missing, relative or oversized request URL")
        sha, size = canonical_sha256(entry)
        obs = HttpObservation(
            index=index,
            source_key=f"har:{index}:{sha[:16]}",
            original_sha256=sha,
            original_size=size,
            method=method,
            url=url,
        )
        started = entry.get("startedDateTime")
        if isinstance(started, str) and len(started) <= 64:
            obs.observed_at = started
        obs.request_headers = _pairs(req.get("headers"))
        post = req.get("postData")
        if isinstance(post, dict):
            text = post.get("text")
            mime = post.get("mimeType")
            obs.request_media_type = mime if isinstance(mime, str) else None
            if isinstance(text, str):
                obs.request_body = text
            elif isinstance(post.get("params"), list):
                obs.request_body = urlencode(_pairs(post["params"]))
                obs.request_media_type = (
                    obs.request_media_type or "application/x-www-form-urlencoded"
                )
            if obs.request_body is not None and len(obs.request_body) > MAX_BODY_CHARS:
                obs.warnings.append("request body exceeds parse limit; stored truncated")
        if obs.request_media_type is None:
            obs.request_media_type = _header(obs.request_headers, "content-type")
        resp = entry.get("response")
        if isinstance(resp, dict):
            status = resp.get("status")
            if isinstance(status, int) and 0 <= status <= 999:
                obs.response_status = status
            obs.response_headers = _pairs(resp.get("headers"))
            content = resp.get("content")
            if isinstance(content, dict):
                mime = content.get("mimeType")
                obs.response_media_type = mime if isinstance(mime, str) else None
                size_v = content.get("size")
                obs.response_body_size = size_v if isinstance(size_v, int) and size_v >= 0 else None
                text = content.get("text")
                if isinstance(text, str):
                    obs.response_body_sha256 = hashlib.sha256(
                        text.encode("utf-8", "surrogatepass")
                    ).hexdigest()
            redirect = resp.get("redirectURL")
            if isinstance(redirect, str) and redirect:
                obs.redirect_url = redirect[:4096]
        try:
            split = urlsplit(url)
            query_pairs = parse_qsl(split.query, keep_blank_values=True)
            path = split.path
        except ValueError:
            query_pairs, path = [], ""
        obs.graphql = detect_graphql(path, query_pairs, obs.request_body, obs.request_media_type)
        return obs
