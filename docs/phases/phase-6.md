# Phase 6: Local workbench

Date: 2026-11-29. Decision record: ADR-0012. Gate (spec §14): browser end-to-end tests, screenshot review,
accessibility checks, and no dummy controls or fabricated metrics.

## What was built
- `rtic ui [--port N] [--open]` serves a loopback-only workbench as the current **human** actor. It runs on
  the standard library's HTTP server with no new runtime dependency, over the same application services as
  the CLI and MCP.
- The frontend is plain HTML, CSS and native ES modules: 148 KB on first load and no build step. It uses system
  fonts and makes no external requests. All data is rendered with DOM text APIs, never `innerHTML`.
- **Shell:** an engagement switcher, compact navigation, main area, a resizable record inspector (drag, or
  Alt+[ / Alt+]), and a status bar showing connection, actor, workspace, schema, scope version and last import.
  Ctrl+K opens a command palette that jumps to views, opens any pasted ID, and searches redacted text. There are
  `g`-key shortcuts, row navigation with arrows or j/k and Enter, Esc and `?` help, plus deep links for every view,
  filter and selection (`#/e/<id>/<view>?…&sel=<id>`). Filters persist per view in localStorage (filter keys
  only, never data). Dark is the default theme; the light theme is designed separately, not inverted.
- **Supporting service changes:**
  - `inventory.list_evidence` (evidence library).
  - Evidence records now link to their subjects, the attempts that cite them, and linked findings.
  - `relationships` now returns display `labels`.
  - `obligations.COVERAGE_SETS`: named filters that match the coverage counts exactly, so every number on the
    overview opens exactly the records it counts (`test_coverage_sets_match_counts`).
  - `reports.render_download`: the same EXPORT check as `write_report`, audited as `report.download`.

## Live updates (added after the Phase 6 gate)
Open views refresh themselves when the engagement changes: an import from the CLI, a result recorded in
another window, a proposal from an AI client over MCP, or a task claim. The page polls `GET /api/e/<id>/pulse`
(the newest successful audit event) every 5 seconds while visible. It never refreshes while a dialog is open
or you are typing; it shows "New: … Refresh view" instead. Changes by other actors raise a notice, and a
status-bar toggle turns auto-refresh off. RTIC never discovers anything by itself: it learns only what is
imported or recorded (ADR-0008). Tested by the browser suite: a CLI import by another person appears
without navigation.

## Spec §12 views: what exists and what does not
| View | Status |
|---|---|
| Engagement overview | **Done.** Objective, scope, coverage with denominators, unknowns, attention lists and latest imports. Every count links to exactly its records |
| Scope editor | **Done.** Version history, draft rules (add/remove), details, human approval with a summary, withdraw, rule explanation (raw vs normalized), and a classifier with draft preview |
| Asset explorer | **Done.** Operations (seen versus declared), assets, full-text search, and an inspector with parameters, aliases, provenance, evidence and observed-state versions. There is no tree view; tables with filters instead |
| Relationship graph | **Done.** Tree layouts (left to right, the default, and top to bottom) showing asset → origin → operation → parameter, plus a radial layout. Depth 1–3, ≤ 200 edges, legend, dashed non-tree links, root picker, keyboard-focusable nodes (Enter inspects, R re-roots) and an equivalent edge table. Grouping and edge-type filters are **not** implemented |
| Assessment matrix | **Done.** A dense table of the five dimensions plus attempts, evidence count, priority and context, with filters including the exact coverage sets, keyboard navigation, and bulk "set execution" and "set applicability". Each item is updated separately with its own row version and audit entry |
| Evidence library | **Done.** Kind (observed, declared, inventory), hashes, source, redaction policy, inert JSON viewer, supports, cited-by and findings |
| Finding review | **Done.** Draft, confirmed and rejected; supporting and contradicting evidence; confirm or reject with the service's evidence rule enforced and its refusal shown; new draft form. Owner editing and retest-record display are **not** implemented |
| Timeline and diff | **Done.** Audit events with actors (including denials), import diff with material and informational changes, conclusions made stale and the rules applied, change records with confirm or dismiss |
| Research notebook | **Not implemented.** The data model has no hypotheses or notebook entries yet (DATA_MODEL "Planned"). The view is not shown rather than faked |
| Integrations and settings | **Partial.** Workspace health (doctor), each adapter's real capabilities and limitations, installed packs and plan preview or generation. There are no privacy settings to change: redaction policy and retention are fixed (ADR-0006) |
| Export center | **Partial.** Audited downloads of Markdown, JSON and CSV reports and of the `.rticx` archive, plus an inert Markdown preview. Field selection is **not** implemented |
| Import (top bar) | **Done.** Browser file upload (≤ 48 MiB) into the same pipeline: preview (dry run), then commit. A changed input disables commit until it is previewed again |
| Review queue | **Done.** AI and operator proposals with accept or reject, review tasks with claim, release, done and cancel |

## Security (tests/security/test_workbench_http.py, 16 tests over real loopback HTTP)
- **Binding and actor:** binds only to loopback; `0.0.0.0`, `::`, other IPs and `localhost` are refused at
  launch. Only human actors may run it, so agents use MCP.
- **Login:** a 256-bit launch token is exchanged at `/login` for an `HttpOnly; SameSite=Strict` cookie. The
  token never appears in the redirect, the cookie or the server log, and wrong or missing tokens get 403.
- **Requests:**
  - A `Host` header that does not name the bound origin gets 421, which defeats DNS rebinding.
  - Writes need `Origin` equal to the bound origin (`localhost:<port>` is not enough), JSON content type and
    the CSRF header. Each of 7 bad variants is refused with no state change.
  - Bodies are validated strictly: unknown fields, invalid JSON and oversized bodies get 400.
  - Downloads are POST-only.
- **Responses:** strict CSP (no `unsafe-inline`), `nosniff`, `no-referrer`, `no-store` and `DENY` framing on
  every response, including errors and static files. Static files are served by allowlisted name, so traversal
  is not expressible.
- **Errors:** permission refusals map to 403 and are audited as denied. Internal errors return a request ID
  and never the exception text.
- **Uploads:** written to `<workspace>/tmp` with mode 0600 and removed afterwards. Browser-supplied path
  components are dropped.

## Browser end-to-end (tests/browser/run.mjs, 18 tests, Chrome 157 headless)
- **Setup:** seeds a fresh synthetic workspace (`scripts/seed_demo.py`), launches the real `rtic ui`, and checks
  every action against the API.
- **Workflows:**
  - Record an attempt and review it; the overview numbers match the backend, and the tile links to exactly
    its records.
  - Dismiss a stale-change record. Reject a prompt-injection proposal shown as text.
  - Confirm a supported finding. An unsupported one is refused visibly, and `<script>` stays literal text.
  - Bulk-set execution on two rows.
  - Scope: draft, add an exclusion, approve, then classify again. Approval in another lead's engagement is
    refused with `permission_denied`.
  - Import a Burp file (preview, then commit). Download an audited report. Re-centre the graph by keyboard.
- **Keyboard only:** `g m`, row arrows, Enter opens the inspector, Esc, Ctrl+K with a pasted ID, `?`, `/`.
- **States:** loading, server error (with request ID), disconnected (status bar plus error state), empty
  engagement and no approved scope, unauthenticated (401), and restricted (403).
- **Accessibility:** axe-core 4.14.1 (WCAG 2.0/2.1 A and AA) on all 11 views plus 3 inspector states, in
  dark and light: **0 violations**. The first runs found nav-shortcut contrast, unfocusable scroll regions and a
  label-in-name mismatch; all three are fixed.
- **Screenshots:** 1440×900 (dark and light), 1280×720 and 390×844 for overview, matrix, inventory, evidence
  and diff. The test fails on any horizontal overflow, and none is found. I reviewed the rendered screens and
  fixed what I saw: grey filler cells, wrapped navigation labels, tall checkbox rows, an oversized filter
  select, stacked decision buttons, and pills whose text did not match their meaning.
- **Performance:** initial load from login to rendered list 398–422 ms over 5 runs (target < 2 s); 148 KB
  transferred.

## Gate evidence
- `uv run pytest -q`: 390 passed. ruff, ruff format and mypy strict are clean. `scripts/smoke.sh` → SMOKE OK,
  now including a workbench login, an API read and a refused foreign Host.
- `cd tests/browser && npm ci && node run.mjs`: 18 passed, 0 failed.
- Network: Python tests may reach only loopback, and only under the `network_allowed` marker. The browser
  tests fail on any request outside the workbench origin.

## Known limitations
- One local operator. The threading server is not a team server (Phase 9).
- Same-OS-user processes can read the token from the terminal (THREAT_MODEL T1/T7).
- No research notebook, graph grouping or filters, export field selection, finding owner editing, or tree view.
- Tables use server-side pagination (100 rows), not virtualization.
- Browser tests run on Chrome only. Firefox is installed but was not tested.
