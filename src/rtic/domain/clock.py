"""UTC timestamps in one canonical, lexicographically sortable string format."""

from __future__ import annotations

from datetime import UTC, datetime

_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def utcnow() -> datetime:
    return datetime.now(UTC)


def to_text(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("naive datetimes are not allowed; use UTC-aware datetimes")
    return dt.astimezone(UTC).strftime(_FMT)


def now_text() -> str:
    return to_text(utcnow())


def parse_text(value: str) -> datetime:
    return datetime.strptime(value, _FMT).replace(tzinfo=UTC)


def parse_user_datetime(value: str) -> datetime:
    """Parse operator input (ISO 8601 date or datetime). Dates mean 00:00 UTC.

    Naive datetimes are rejected rather than guessed, except plain dates.
    """
    value = value.strip()
    if len(value) == 10:
        return datetime.fromisoformat(value).replace(tzinfo=UTC)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("datetime must include a timezone (e.g. 2026-12-01T00:00:00Z)")
    return dt.astimezone(UTC)
