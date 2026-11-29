# ADR-0012: Local workbench: stdlib HTTP server, no-build frontend, loopback session security

- Status: accepted
- Date: 2026-11-29

## Context
Phase 6 adds a browser workbench (spec §12) over the same application services as the CLI and MCP. The spec
suggests React, TypeScript and Vite "if justified", and an optional FastAPI or similarly small HTTP adapter. It
also requires local-only defaults, safe rendering of untrusted evidence, no external requests, and real
backend behaviour for every control.

## Decision
1. **Server:** the standard library's `http.server.ThreadingHTTPServer` with a small router
   (`rtic.interfaces.web`). There is no new runtime dependency. Every handler calls an application service with
   a per-request `ServiceContext`, so permission checks, validation, transactions and audit stay where they
   are (ADR-0005).
2. **Loopback only:** the server binds `127.0.0.1` or `::1` and refuses any other address. There is no LAN
   mode; team mode is Phase 9.
3. **Human actor only:** `rtic ui` refuses `agent:` actors. AI clients use MCP. A human in the browser has
   exactly the permissions the same human has in the CLI.
4. **Session security against other local web pages and DNS rebinding:**
   - A random launch token (256 bit) is printed once as a `/login?token=…` URL. It is exchanged for an
     `HttpOnly; SameSite=Strict` session cookie, then the browser is redirected to `/`.
   - Every request must carry a `Host` header naming the bound loopback address and port, or `localhost` with
     that port. Anything else is rejected, which defeats DNS rebinding.
   - Every API request needs the session cookie. Every write (POST) also needs an `Origin` equal to the
     server's own origin, `Content-Type: application/json`, and an `X-RTIC-CSRF` header matching the
     per-session CSRF token.
   - Response headers: a strict CSP (`default-src 'none'`; scripts, styles, images and connections from
     `'self'` only; `frame-ancestors 'none'`), plus `nosniff`, `no-referrer` and `no-store` for API responses.
5. **Frontend without a build step:** plain HTML, CSS and native ES modules served from the package, using
   system fonts. There are no npm runtime dependencies, no CDN and no inline scripts or styles. All imported
   data is rendered with `textContent` and DOM APIs, never `innerHTML`, so evidence is inert by construction.
   The relationship view is a small hand-written SVG of a bounded neighbourhood, paired with an equivalent
   list.
6. **Browser tests** use `playwright-core` and `axe-core` as **dev-only** pinned npm packages in
   `tests/browser/`. They drive the locally installed Chrome. They are never shipped and never needed at
   runtime.

## Why not React, Vite or FastAPI
They would add a build toolchain, hundreds of transitive packages to audit (spec §16, compromised
dependencies) and an ASGI server. The views are dense tables, forms and inspectors that the platform's own DOM
APIs handle well. If the UI later outgrows hand-written modules, revisit this with measurements.

## Consequences
- `pip install rtic` includes the workbench and needs nothing beyond Python.
- Another process running as the same OS user can still read the token from the terminal or the process list.
  Same-user isolation is out of scope (THREAT_MODEL T1/T7).
- The threading server suits one local operator. It is not a team server.
