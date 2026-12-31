"""Redaction reads untrusted text, so its patterns must not need quadratic time."""

from __future__ import annotations

import time

import pytest

from rtic.evidence.redaction import Redactor


@pytest.mark.parametrize("unit", ["a", "a.", "a@", "a.@", "key=", "a:", "-", "://a:", "eyJ", "A1"])
def test_long_runs_are_redacted_in_linear_time(unit: str) -> None:
    r = Redactor(b"k" * 32)
    text = unit * (60_000 // len(unit))
    for scrub in (r.scrub_text, r.scrub_unparsed):
        started = time.process_time()
        scrub(text)
        assert time.process_time() - started < 3, scrub.__name__


def test_an_address_after_a_long_run_is_still_found() -> None:
    r = Redactor(b"k" * 32)
    for text in ("x." * 50 + "jane@corp.example", "-jane@corp.example", "<jane@corp.example>"):
        assert "jane" not in r.scrub_text(text)


@pytest.mark.parametrize("joint", ["%2C", "%20", "+", "-", ",", ";", "%", ".", "_"])
def test_every_address_in_a_joined_list_is_redacted(joint: str) -> None:
    text = joint.join(["jane@corp.example", "omar@corp.example", "li@corp.example"])
    out = Redactor(b"k" * 32).scrub_text(text)
    assert not any(name in out for name in ("jane", "omar", "li@")), out
