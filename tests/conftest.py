"""Global test guards.

1. A socket guard: any non-AF_UNIX connection attempt fails the test. This verifies that core
   workflows produce zero network or target traffic (spec §15, ADR-0008). Tests marked
   `network_allowed` (the loopback workbench) may reach 127.0.0.1 and ::1, and nothing else.
2. RTIC_HOME points at a per-test temporary directory, so tests never touch user data.
3. Hypothesis runs without per-example deadlines: wall-clock limits on a loaded machine are not a
   correctness signal. (The rare Phase 5b/2b failure turned out to be a test-selection bug in
   test_obligations.py, not Hypothesis; see docs/STATUS.md.)
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from hypothesis import settings

settings.register_profile("rtic", deadline=None)
settings.load_profile("rtic")


class NetworkAccessDenied(AssertionError):
    pass


_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_create_connection = socket.create_connection
_real_getaddrinfo = socket.getaddrinfo

NETWORK_ATTEMPTS: list[str] = []


# Set only while a test marked `network_allowed` runs; even then only loopback is reachable.
_GUARD = {"loopback_allowed": False}
_LOOPBACK = ("127.0.0.1", "::1")


def _loopback(address: Any) -> bool:
    host = address[0] if isinstance(address, tuple) and address else address
    return _GUARD["loopback_allowed"] and host in _LOOPBACK


def _guard(sock: socket.socket, address: Any) -> None:
    if sock.family == socket.AF_UNIX or _loopback(address):
        return
    NETWORK_ATTEMPTS.append(repr(address))
    raise NetworkAccessDenied(f"network access attempted during tests: {address!r}")


def _connect(self: socket.socket, address: Any) -> None:
    _guard(self, address)
    _real_connect(self, address)


def _connect_ex(self: socket.socket, address: Any) -> int:
    _guard(self, address)
    return _real_connect_ex(self, address)


def _create_connection(address: Any, *args: Any, **kwargs: Any) -> socket.socket:
    if _loopback(address):
        return _real_create_connection(address, *args, **kwargs)
    NETWORK_ATTEMPTS.append(repr(address))
    raise NetworkAccessDenied(f"network access attempted during tests: {address!r}")


def _getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
    if _loopback((host,)):
        return _real_getaddrinfo(host, *args, **kwargs)
    NETWORK_ATTEMPTS.append(f"dns:{host!r}")
    raise NetworkAccessDenied(f"DNS resolution attempted during tests: {host!r}")


def pytest_configure(config: pytest.Config) -> None:
    socket.socket.connect = _connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _connect_ex  # type: ignore[method-assign]
    socket.create_connection = _create_connection  # type: ignore[assignment]
    socket.getaddrinfo = _getaddrinfo  # type: ignore[assignment]


def pytest_unconfigure(config: pytest.Config) -> None:
    socket.socket.connect = _real_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _real_connect_ex  # type: ignore[method-assign]
    socket.create_connection = _real_create_connection
    socket.getaddrinfo = _real_getaddrinfo


@pytest.fixture(autouse=True)
def _loopback_marker(request: pytest.FixtureRequest) -> Iterator[None]:
    _GUARD["loopback_allowed"] = request.node.get_closest_marker("network_allowed") is not None
    yield
    _GUARD["loopback_allowed"] = False


@pytest.fixture(autouse=True)
def rtic_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "rtic-home"
    monkeypatch.setenv("RTIC_HOME", str(home))
    monkeypatch.delenv("RTIC_WORKSPACE", raising=False)
    monkeypatch.setenv("RTIC_ACTOR", "human:tester")
    before = len(NETWORK_ATTEMPTS)
    yield home
    assert len(NETWORK_ATTEMPTS) == before, f"network attempts: {NETWORK_ATTEMPTS[before:]}"
