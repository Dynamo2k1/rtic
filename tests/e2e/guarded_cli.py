"""Run the rtic CLI in a child process with all non-AF_UNIX network access disabled."""

from __future__ import annotations

import socket
import sys


def _deny(*args: object, **kwargs: object) -> None:
    sys.stderr.write(f"NETWORK_ATTEMPT {args!r}\n")
    raise SystemExit(97)


_real_connect = socket.socket.connect


def _connect(self: socket.socket, address: object) -> None:
    if self.family == socket.AF_UNIX:
        _real_connect(self, address)  # type: ignore[arg-type]
        return
    _deny(address)


socket.socket.connect = _connect  # type: ignore[method-assign]
socket.socket.connect_ex = lambda self, a: _deny(a)  # type: ignore[method-assign, assignment, return-value]
socket.create_connection = _deny  # type: ignore[assignment]
socket.getaddrinfo = _deny  # type: ignore[assignment]

from rtic.interfaces.cli.main import app  # noqa: E402

app(prog_name="rtic")
