"""Loopback-only workbench server (ADR-0012).

Standard library only. Each API request opens its own ``ServiceContext`` as the launching human
actor, calls one application service and closes it. Business rules, permission checks and audit
stay in ``rtic.application``. This module only adds transport security:

- binds 127.0.0.1 or ::1 only;
- ``Host`` must name the bound address/port (or ``localhost:<port>``), which defeats DNS rebinding;
- the launch token is exchanged for an ``HttpOnly; SameSite=Strict`` session cookie at ``/login``;
- writes need the session cookie, ``Origin`` equal to the server origin, JSON content type and the
  per-session ``X-RTIC-CSRF`` header;
- strict CSP and no-store, nosniff and no-referrer headers on every response.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import re
import secrets
import socket
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any
from urllib.parse import parse_qs, urlsplit

from pydantic import BaseModel

from rtic.application.context import ServiceContext, open_context, parse_actor_label
from rtic.domain.enums import ActorKind
from rtic.errors import RticError, ValidationFailed
from rtic.storage.paths import WorkspacePaths

COOKIE = "rtic_session"
MAX_JSON_BODY = 1024 * 1024
STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)
_STATUS = {
    "not_found": HTTPStatus.NOT_FOUND,
    "permission_denied": HTTPStatus.FORBIDDEN,
    "validation_failed": HTTPStatus.BAD_REQUEST,
    "conflict": HTTPStatus.CONFLICT,
    "invalid_transition": HTTPStatus.CONFLICT,
    "workspace_error": HTTPStatus.SERVICE_UNAVAILABLE,
    "migration_error": HTTPStatus.SERVICE_UNAVAILABLE,
}

Handler = Callable[["Request"], Any]


@dataclass
class Request:
    ctx: ServiceContext
    params: dict[str, str]
    query: dict[str, str]
    body: dict[str, Any]

    def q(self, name: str, default: str | None = None) -> str | None:
        value = self.query.get(name)
        return value if value not in (None, "") else default

    def qint(self, name: str, default: int, lo: int = 1, hi: int = 500) -> int:
        raw = self.query.get(name)
        if raw in (None, ""):
            return default
        try:
            value = int(raw)
        except ValueError as exc:
            raise ValidationFailed(f"query parameter '{name}' must be an integer") from exc
        if not lo <= value <= hi:
            raise ValidationFailed(f"query parameter '{name}' must be between {lo} and {hi}")
        return value


@dataclass
class Route:
    method: str
    parts: tuple[str, ...]  # literal segments, or "{name}" placeholders
    handler: Handler
    write: bool
    max_body: int = MAX_JSON_BODY

    def match(self, method: str, segments: list[str]) -> dict[str, str] | None:
        if method != self.method or len(segments) != len(self.parts):
            return None
        params: dict[str, str] = {}
        for part, seg in zip(self.parts, segments, strict=True):
            if part.startswith("{"):
                if not seg or len(seg) > 200:
                    return None
                params[part[1:-1]] = seg
            elif part != seg:
                return None
        return params


@dataclass
class Router:
    routes: list[Route] = field(default_factory=list)

    def add(self, method: str, path: str, handler: Handler, max_body: int = MAX_JSON_BODY) -> None:
        parts = tuple(p for p in path.strip("/").split("/") if p)
        self.routes.append(Route(method, parts, handler, method != "GET", max_body))

    def get(self, path: str) -> Callable[[Handler], Handler]:
        def deco(fn: Handler) -> Handler:
            self.add("GET", path, fn)
            return fn

        return deco

    def post(self, path: str, max_body: int = MAX_JSON_BODY) -> Callable[[Handler], Handler]:
        def deco(fn: Handler) -> Handler:
            self.add("POST", path, fn, max_body)
            return fn

        return deco

    def find(self, method: str, path: str) -> tuple[Route, dict[str, str]] | bool | None:
        """Route and params; False if the path exists with another method; None if unknown."""
        segments = [s for s in path.strip("/").split("/") if s]
        other_method = False
        for route in self.routes:
            params = route.match(method, segments)
            if params is not None:
                return route, params
            if route.match(route.method, segments) is not None:
                other_method = True
        return False if other_method else None


def jsonable(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(v) for v in value]
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if hasattr(value, "keys") and hasattr(value, "__getitem__"):  # sqlite3.Row
        return {k: jsonable(value[k]) for k in value.keys()}  # noqa: SIM118
    return value


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Workbench(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        paths: WorkspacePaths,
        actor: str,
        router: Router,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        quiet: bool = False,
    ) -> None:
        kind, _ = parse_actor_label(actor)
        if kind is not ActorKind.HUMAN:
            raise ValidationFailed(
                "the workbench runs only as a 'human:<name>' actor; AI clients use MCP"
            )
        if not _is_loopback(host):
            raise ValidationFailed(
                "the workbench binds only to a loopback address (127.0.0.1, ::1)"
            )
        # Fail fast on an uninitialized or outdated workspace, and register the actor.
        open_context(paths, actor).close()
        self.paths = paths
        self.actor = actor
        self.router = router
        self.quiet = quiet
        self.token = secrets.token_urlsafe(32)
        self.sessions: dict[str, str] = {}  # session id -> csrf token
        self.lock = threading.Lock()
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, port), _Handler)
        bound_host, bound_port = self.server_address[0], self.server_address[1]
        self.bound_host = str(bound_host)
        self.port = int(bound_port)
        literal = f"[{self.bound_host}]" if ":" in self.bound_host else self.bound_host
        self.origin = f"http://{literal}:{self.port}"
        self.allowed_hosts = {f"{literal}:{self.port}", f"localhost:{self.port}"}
        # Cookies are scoped by host, not port: a per-port name keeps two local workbenches (for
        # example two workspaces) from overwriting each other's session.
        self.cookie_name = f"{COOKIE}_{self.port}"
        self.started = time.time()

    @property
    def login_url(self) -> str:
        return f"{self.origin}/login?token={self.token}"

    def new_session(self) -> tuple[str, str]:
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[sid] = csrf
        return sid, csrf

    def csrf_for(self, sid: str | None) -> str | None:
        if not sid:
            return None
        with self.lock:
            return self.sessions.get(sid)


_STATIC_NAME = re.compile(r"^(?:js/)?[a-z0-9][a-z0-9_-]{0,63}\.(?:html|css|mjs|svg|ico)$")


def _static_file(name: str) -> bytes | None:
    """Packaged asset by allowlisted name; no path traversal is expressible."""
    if not _STATIC_NAME.match(name):
        return None
    try:
        res = resources.files("rtic.interfaces.web").joinpath("static", *name.split("/"))
        return res.read_bytes() if res.is_file() else None
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
        return None


class _Handler(BaseHTTPRequestHandler):
    server: Workbench
    protocol_version = "HTTP/1.1"
    server_version = "rtic-workbench"
    sys_version = ""

    # ------------------------------------------------------------------ plumbing

    def log_message(self, format: str, *args: Any) -> None:
        if not self.server.quiet:
            path = urlsplit(self.path).path  # never log query strings (the login token)
            sys.stderr.write(
                f"[workbench] {self.command} {path} {args[1] if len(args) > 1 else ''}\n"
            )

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: Any, extra: dict[str, str] | None = None) -> None:
        body = json.dumps(jsonable(payload), ensure_ascii=False, sort_keys=True).encode()
        self._send(status, body, "application/json; charset=utf-8", extra)

    def _error(self, status: int, code: str, message: str, **details: Any) -> None:
        payload: dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
        if details:
            payload["error"]["details"] = details
        self._json(status, payload)

    def _cookie(self) -> str | None:
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == self.server.cookie_name:
                return value
        return None

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in self.server.allowed_hosts

    # ------------------------------------------------------------------ verbs

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._method_not_allowed()

    do_DELETE = do_PATCH = do_PUT

    def _method_not_allowed(self) -> None:
        if self._host_ok():
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "method not allowed")
        else:
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "bad_host", "unexpected Host header")

    def _dispatch(self, method: str) -> None:
        if not self._host_ok():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "bad_host", "unexpected Host header")
            return
        url = urlsplit(self.path)
        path = url.path
        if path == "/login":
            self._login(parse_qs(url.query))
            return
        session = self._cookie()
        csrf = self.server.csrf_for(session)
        if path.startswith("/api/"):
            self._api(method, path[4:], url.query, csrf)
            return
        if method != "GET":
            self._method_not_allowed()
            return
        if csrf is None:
            body = (
                b"<!doctype html><meta charset=utf-8><title>RTIC workbench</title>"
                b"<p>Open the login link printed by <code>rtic ui</code> in the terminal.</p>"
            )
            self._send(HTTPStatus.UNAUTHORIZED, body, "text/html; charset=utf-8")
            return
        name = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
        data = _static_file(name)
        if data is None:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "no such file")
            return
        ext = name[name.rfind(".") :]
        self._send(HTTPStatus.OK, data, STATIC_TYPES.get(ext, "application/octet-stream"))

    def _login(self, query: dict[str, list[str]]) -> None:
        supplied = (query.get("token") or [""])[0]
        if not hmac.compare_digest(supplied.encode(), self.server.token.encode()):
            self._error(HTTPStatus.FORBIDDEN, "permission_denied", "invalid or missing token")
            return
        sid, _ = self.server.new_session()
        cookie = f"{self.server.cookie_name}={sid}; HttpOnly; SameSite=Strict; Path=/"
        self._send(HTTPStatus.SEE_OTHER, b"", "text/plain", {"Location": "/", "Set-Cookie": cookie})

    def _api(self, method: str, path: str, query_text: str, csrf: str | None) -> None:
        request_id = uuid.uuid4().hex[:12]
        if csrf is None:
            self._error(HTTPStatus.UNAUTHORIZED, "unauthenticated", "no valid session")
            return
        found = self.server.router.find(method, path)
        if found is None:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "unknown API path")
            return
        if found is False:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "method not allowed")
            return
        route, params = found  # type: ignore[misc]
        body: dict[str, Any] = {}
        if route.write:
            problem = self._write_guard(csrf)
            if problem:
                self._error(HTTPStatus.FORBIDDEN, "permission_denied", problem)
                return
            try:
                body = self._read_json(route.max_body)
            except ValidationFailed as exc:
                self._error(HTTPStatus.BAD_REQUEST, "validation_failed", str(exc))
                return
        query = {k: v[0] for k, v in parse_qs(query_text, keep_blank_values=True).items()}
        try:
            ctx = open_context(self.server.paths, self.server.actor)
        except RticError as exc:
            self._error(_STATUS.get(exc.code, 500), exc.code, str(exc))
            return
        try:
            result: Any = route.handler(Request(ctx, params, query, body))
            if path == "/session":
                result = {**result, "csrf": csrf}
        except RticError as exc:
            info = exc.to_dict()
            self._json(
                _STATUS.get(exc.code, HTTPStatus.BAD_REQUEST),
                {"ok": False, "error": {**info, "request_id": request_id}},
            )
            return
        except Exception as exc:
            sys.stderr.write(f"[workbench] {request_id} internal error: {type(exc).__name__}\n")
            self._error(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal error; see the server log",
                request_id=request_id,
            )
            return
        finally:
            ctx.close()
        if isinstance(result, Download):
            self._send(
                HTTPStatus.OK,
                result.data,
                result.content_type,
                {"Content-Disposition": f'attachment; filename="{result.filename}"'},
            )
            return
        self._json(HTTPStatus.OK, {"ok": True, "result": result, "request_id": request_id})

    def _write_guard(self, csrf: str) -> str | None:
        if (self.headers.get("Origin") or "") != self.server.origin:
            return "cross-origin or missing Origin header"
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return "writes must use Content-Type: application/json"
        supplied = self.headers.get("X-RTIC-CSRF") or ""
        if not hmac.compare_digest(supplied.encode(), csrf.encode()):
            return "missing or invalid CSRF token"
        return None

    def _read_json(self, limit: int) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError as exc:
            raise ValidationFailed("invalid Content-Length") from exc
        if length < 0 or length > limit:
            raise ValidationFailed(f"request body must be at most {limit} bytes")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValidationFailed("request body is not valid JSON") from exc
        if not isinstance(data, dict):
            raise ValidationFailed("request body must be a JSON object")
        return data


@dataclass(frozen=True)
class Download:
    """A handler result sent as a file attachment instead of JSON."""

    data: bytes
    content_type: str
    filename: str


def serve(
    paths: WorkspacePaths,
    actor: str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = False,
) -> None:
    """Run the workbench until interrupted. Prints the one-time login URL to stdout."""
    from rtic.interfaces.web.api import router  # noqa: PLC0415 - registers the routes

    server = Workbench(paths, actor, router, host=host, port=port)
    print(f"RTIC workbench for {actor} (workspace '{paths.name}')", flush=True)
    print(f"open: {server.login_url}", flush=True)
    print("loopback only; press Ctrl+C to stop", flush=True)
    if open_browser:
        import webbrowser  # noqa: PLC0415

        webbrowser.open(server.login_url)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
