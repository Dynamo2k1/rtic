# Changelog

All notable changes to this project are documented here. The project follows semantic versioning.

## [Unreleased]
### Added
- Network services: `rtic import file … --format nmap` (nmap XML, verified with genuine nmap 7.98 output),
  services as interfaces with version history (a version change is material), obligations on interfaces,
  the `network` pack (8 controls, also TLS and cleartext checks for web origins), an Inventory → Services
  tab, and migration 0007 (ADR-0013, docs/integrations/nmap.md).
- Upgrade tests now use a frozen workspace written by rtic at schema 5.
- `rtic inventory entities`: directory objects with the flags that are on. Import diffs, the evidence filter,
  CLI tables and obligation proposals now cover services and directory objects as well as web operations.
- Workbench: directory objects throughout (Inventory → Objects, inspector with on, off and not-reported flags,
  matrix, graph, import diff, evidence filter) and SharpHound files in the import form.
- Workbench: coverage map (`g c`). Every obligation is in exactly one state (reviewed, not yet accepted, stale,
  blocked, not done, applicability unknown, not applicable), shown in total and per control and asset, and
  every mark opens its records. A burn-up replays the recorded history: the total rises when imports add work.
  The Overview leads with the same bar. New obligation filters `state` and `asset`.
- MCP contract 1.5: safety rules come first in the server instructions and survive client truncation; concise
  obligation lists (about a fifth of the former size); gaps per control; `state` and `asset_id` filters; the prompts
  `resume`, `plan_next`, `record_attempt` and `review_stale`; long records are shortened instead of refused.
- Control packs 0.2.0: every reference names its edition (WSTG 4.2, API Security Top 10 2023, ASVS 5.0.0,
  ATT&CK 20.2, CWE 5.1). General CWEs that MITRE discourages for mapping were replaced. Run
  `rtic pack install <name>` to get them. NOTICE file added.
- `rtic plan --reassess`.
- Findings: CVSS 3.1 and 4.0 vectors with a computed score, a weakness (CWE), and a required reason when the severity
  differs from the CVSS rating. A calculator in the workbench. Scores appear in lists, reports and CSV with their
  version and are never compared across versions. Drafts can be edited (`rtic finding edit`, or Edit in the workbench);
  reviewed findings cannot. Migration 0009.
- **HTML report** (`rtic report <engagement> --output report.html`, or Reports in the workbench): one file that opens
  without a network, has no scripts and prints cleanly. It shows the findings, coverage charts, what was not tested and
  why, retests beside the original result, a timeline, scope and sources.
- `rtic report <engagement> --check`, and the same list in the workbench: what to settle before sending a report. It
  also finds text saved by older versions that still looks like a password, token or cookie.
- **Scanner results**, kept apart from findings (ADR-0016), and a Nuclei JSON importer (`--format nuclei`,
  docs/integrations/nuclei.md). Repeated reports of one problem become one result with every sighting, and RTIC shows
  which fields it compared. Dismiss with a reason, or turn one or more results into a draft finding: `rtic result …`, the
  Scanner results view (`g n`), and the read-only MCP tool `list_scanner_results`. A later scan never closes anything.
  Migration 0010, archive format 4 (older archives still restore).
- **WSTG pack** (`rtic pack install wstg`): one check for each of the 97 tests of the OWASP Web Security Testing Guide 4.2
  on each web origin, with RTIC's own short objectives. Tests that need something nobody has seen yet start undecided.
- **Framework checklists** (Coverage map, "Framework checklists"; `rtic checklist <engagement> wstg|asvs|api-top-10`; MCP
  `get_coverage(checklist=…)`): your plan, item by item. An item that no check refers to is "not in the plan", which is
  not the same as "not done".
- Workbench: install the built-in control packs under Settings.
- **Retests** (Findings, "Retests and accepted risk"; `rtic finding retests`): every confirmed finding with its original
  result beside the latest retest. "Not observed" needs a retest that a person accepted, and one place that is still open
  keeps the finding open. Reports show the state; before, they left out a second retest of the same finding.
- **Accepted risk** (`rtic finding accept-risk`, `end-risk`): who accepts a finding, why and until when, at most a year
  ahead. After that day the brief and the report check ask again. Agents cannot accept a risk. Archive format 5.
- **Views:** the matrix and the scanner results start with named views, each with its number of rows (to review, stale,
  not done, blocked and more). Save your own filters and sort order under a name; it works in every engagement.
- **Sorting:** click a column head to sort the whole list, not only the page you see.
- **Batch review:** check several results and review them together. The dialog lists each one first, and sets aside those
  that need a closer look, with the reason. Dismissing many scanner results shows the rules and ratings you would dismiss.
- **Surface map** (`g l`, replaces Relationships): one tree from the engagement over hosts, services and operations to
  findings and their evidence. Every record shows how much of its assessment is reviewed and its worst finding.
  Look-alike records are grouped, and every number opens. Find a record by name, highlight one state, make any record the
  root, and go back to exactly the same picture. Four layouts, one of them a table with the same content; the keyboard
  works as in any tree. Save it as SVG or PNG, with names hidden if you want to share it.
- **Nessus importer** (`--format nessus`, docs/integrations/nessus.md): rated items become scanner results and open ports
  become services. The scan policy and raw output are never stored.
- **Prowler importer and a cloud pack** (`--format prowler`, `rtic pack install cloud`, docs/integrations/prowler.md,
  ADR-0017). A cloud account becomes six subjects with 25 obligations for AWS, Azure or Google Cloud. Failed checks are
  scanner results, also when they were muted; passed checks are evidence. A later pass is shown and closes nothing.
- **ffuf, httpx and subfinder importers** (`--format ffuf|httpx|subfinder`, docs/integrations/web-tools.md). Command
  lines, headers, POST data and raw traffic in these files are never read.
- **Proof you can check.** An attempt can name its proof and its baseline (the normal result), quote the exact words,
  and say what was not tried. RTIC refuses a quote that is not in the stored evidence, compares it again on every read,
  and warns about a proof without a baseline or a quote that the baseline also holds. "Quote matched" only means that the
  words are there. Reports show the quotes and list what tests left out. In the CLI (`--proof`, `--quote`, `--baseline`,
  `--not-tried`), the workbench and MCP. Migration 0011. Reports quote only recorded attempts, never proposals.
- **`rtic brief <engagement>`**: where the work stands. Accepted findings and results come first, with their evidence;
  proposals are labelled as unreviewed; the next steps come last, each with its command. The workbench overview and MCP
  (`get_engagement_context`) show the same steps.
- `rtic report <engagement> --check` also names accepted results without evidence, proof, conditions or a note of what
  was not tried, and lists which checks passed and which it skipped, with the reason. Agents can read it with the new MCP
  tool `check_record`.
- `rtic obligation list --state`.
- Workbench: single-key shortcuts can be turned off in the shortcuts dialog (WCAG 2.1.4), and screen readers
  no longer re-read a whole view on every change.
### Changed
- Installing a newer pack version no longer duplicates planned or assessed work (ADR-0015). A bare pack name in
  coverage filters covers all installed versions.
### Security
- Long scanner texts are redacted before they are cut. Before, the cut could leave the first part of a key or token in the
  database (scanner importers, unreleased versions only).
- An import with a very long run of letters and dots could keep the redaction busy for minutes or hours. The search for
  e-mail addresses now needs time in proportion to the length.
- Notes and reasons that people or agents type are redacted before they are stored, everywhere: blockers, "not
  applicable" reasons, review notes, decisions, tasks, program and engagement text, and scope notes. Before, only
  attempts, findings and proposals were. `rtic report <engagement> --check` now also looks for old secrets in them.
  A proposal with unknown payload fields is refused.
- **Redaction of pasted headers.** In free text (attempt summaries, findings, notes, proposals) and in bodies that
  could not be parsed, `Authorization: Bearer <token>` lost only the word "Bearer" and kept the token, and
  `Cookie: a=1; b=2` kept every cookie after the first unless its name looked sensitive. Whole header values are now
  redacted, also in curl commands and code (policy `redaction/3`). Imported HAR and Burp headers were not affected.
  Text saved by earlier versions is not changed: search it for `Authorization` and `Cookie`, and rotate what you find.
- **Redaction of secrets behind a harmless name.** In free text, the first query parameter of a URL
  (`https://host/?token=…`), chained names (`note:password=…`) and quoted values with spaces kept their secret. They
  are redacted now. As above, text saved by earlier versions is not changed: also search it for `token=`, `key=` and
  `password`.
- MCP setup mode: an agent can import files only from folders named with `--import-root` (none by default).
  **Existing `--allow-setup` configurations need this flag to import.**
- MCP setup mode: `--engagement` now also blocks creating programs and engagements and installing packs.
- `draft_scope` applies a supplied expiry, source and notes to an existing draft (they were silently
  ignored), and a failed call no longer leaves part of its rules behind.
### Fixed
- Workbench: a slow answer of a view you had left could replace the view you were on.
- Workbench: the status bar could show the scope and last import twice.
- Workbench: lists refresh at once after bulk actions, settings changes and decisions, instead of at the next live update.
- The scope approval command that MCP suggests now works as printed.
- Report exports could have omitted obligations whose subject is not a web operation (inner join); the
  report query now left-joins subjects.
- Auto-import folder: `rtic watch <engagement> <folder> [--once]` imports new HAR, Burp XML, OpenAPI and
  inventory files through the normal pipeline. It waits for files to settle, deduplicates content, keeps
  state across restarts, and never modifies files, follows symlinks or reads subfolders
  (docs/integrations/auto-import.md).

## [0.1.0] - 2026-11-29
First release. Everything below this heading up to the end of the file is included.
### Added
- Workbench: tree layouts for relationships (left to right and top to bottom, plus radial) and live updates.
  Open views refresh when the engagement changes (imports, results, AI proposals, task claims), using
  `GET /api/e/<id>/pulse` and an on/off toggle.
- Phase 7 release engineering:
  - GitHub Actions CI (SHA-pinned; Python 3.12–3.14; browser; package and audit) and `scripts/ci.sh` (the
    same steps on a fresh clone);
  - `scripts/install_check.sh` (clean install from a wheel with hash-checked locked dependencies);
  - `scripts/release_audit.sh` (pip-audit, CycloneDX SBOM, licences, npm audit);
  - `scripts/demo.sh` (synthetic demo with guarded reset);
  - docs/release (checklist, security review, third-party notices).
- Phase 6 local workbench: `rtic ui` (loopback-only, human-only, standard-library server, no-build ES-module
  frontend, ADR-0012).
  - Views: overview (exact count links), scope editor, inventory, relationships, assessment matrix with bulk
    actions, evidence library, findings, timeline and diff, review queue, browser import, reports and archive
    download, settings.
  - Security: session, CSRF, Origin and Host checks, and a strict CSP.
  - Tests: browser end-to-end and axe accessibility tests (`tests/browser/`); synthetic demo seeding
    (`scripts/seed_demo.py`).
- Services: `inventory.list_evidence`; evidence links (subjects, citing attempts, findings); graph node
  `labels`; `obligations.COVERAGE_SETS` (exact coverage-count filters); `reports.render_download` (audited).
- OpenAPI adapter (`--format openapi`, OpenAPI 3.0/3.1 and Swagger 2.0, JSON or YAML, local `$ref` only,
  `--base-url` for relative servers). Declared operations are counted apart from observed traffic
  (`declared_count`), and declared parameters include `path` (ADR-0011, docs/integrations/openapi.md).
- Burp Suite *Save items* XML adapter (`--format burp`, defusedxml, streaming). Comments are not imported. It is
  tested against a synthetic export that matches the HAR fixture, and not yet against a real Burp export
  (docs/integrations/burp.md).
- Migration 0006 with table rebuilds checked by `PRAGMA foreign_key_check` (`-- rtic:foreign-keys-off`).
- Fixtures: `api-a.openapi.yaml`, `api-a-common.yaml`, `api-b.swagger.json`, `api-c.openapi.yaml`,
  `web-a.burp.xml`, and OpenAPI Initiative example documents (CC BY 4.0) in `fixtures/third-party/`.
- Genuine Burp Suite Community 2026.3.3 *Save items* exports (base64 and plain) of synthetic traffic in
  `fixtures/genuine/`. The Burp adapter is now verified against them.
### Fixed
- `src/rtic/evidence` (redaction engine) was hidden from git by an unanchored `.gitignore` pattern, so
  wheels built from the repository could not run. It is now committed, with a regression test.
- Two workbenches in one browser logged each other out (shared cookie name); the cookie name now includes the
  port. Upload files are created 0600 with `O_EXCL`.
### Changed
- MCP outputs (additive, contract v1.2): `get_relationships` carries node `labels`, and evidence records carry
  `subjects`, `attempts` and `findings`.
- Redaction policy `redaction/2`: query values in `Location`, `Content-Location` and `Referer` headers are now
  redacted. Policy 1 stored them after free-text scrubbing only.
- Inventory adapter evidence is stored with kind `inventory_row` instead of `http_exchange`.
- Reports: `rtic report --format markdown|json|csv-obligations|csv-findings` with the statements §13 requires,
  separate outcome categories, formula-injection-safe CSV and escaped Markdown (human only, audited).
- MCP client verification: Claude Code 2.1.332 and Codex CLI 0.166.0 pass discovery, read, idempotent draft,
  error-path, lease, restart and cross-client checks against a synthetic workspace (docs/integrations/mcp-clients.md).
- Phase 5 historical intelligence: observed-state versions of assets and operations (migration 0005),
  deterministic material-change rules (ADR-0010), staleness of dependent conclusions with change records and
  reasons (also on scope changes), human triage (`rtic change confirm|dismiss`), retests as new attempts,
  `rtic import diff`, `rtic inventory versions`, review-task leases (`rtic task …`), MCP contract v1.1 (+6 tools),
  archive format v2 (v1 still restores), and the `web-a-revised.har` fixture.
- Phase 4b export and recovery: `rtic export` (redacted `.rticx` archive with manifest and hashes), `rtic restore`
  (validated, collision-aware, verified restore into an isolated workspace), `rtic backup` and
  `rtic restore-backup` (SQLite online backup plus key and manifest, verified restore).
- Phase 4 MCP server (`rtic mcp serve --actor agent:<client>`, stdio, contract v1): 11 bounded read tools and 4 draft
  tools, an engagement brief resource, unknown-argument rejection, untrusted-content labeling, engagement
  restriction, and idempotent attributable proposals with human decisions (`rtic proposal list|accept|reject`).
- Phase 3 obligations: data-only versioned control packs (starter `web-api@0.1.0`, experimental), assessment
  contexts, explained plan generation, five-dimension obligation lifecycle with DB-enforced invariants, immutable
  attempts, AI proposals requiring human acceptance, review, evidence-gated findings, and coverage with explicit
  denominators (`rtic pack|context|plan|obligation|finding|coverage`).
- Phase 2 evidence and web inventory: redaction engine (headers, cookies, sensitive fields, secret patterns,
  unparsed-body name/value redaction, keyed fingerprints), HAR and JSON/CSV inventory imports with dry-run preview,
  idempotency, scope classification, quarantine or drop of out-of-scope entries, web inventory with provenance,
  typed relationships, FTS search, and CLI `rtic import` and `rtic inventory`.
- Phase 1 foundation: workspace init/migrate/doctor, programs, engagements (required authorization
  reference, status lifecycle, designated human approvers), versioned scope with human-only approval,
  deterministic scope classification (allow / deny / needs_review), append-only audit log including denials,
  and the `rtic` CLI with `--json`.
