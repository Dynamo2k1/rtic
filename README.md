# RTIC: Red Team Intelligence Core

[![M8ven Score](https://m8ven.ai/badge/mcp/dynamo2k1-rtic-desqph?v=9cd9742a19e756b28053152309045829)](https://m8ven.ai/mcp/dynamo2k1-rtic-desqph?s=readme)

> **v0.1.0** (alpha). Implemented: foundation, evidence and web inventory (HAR, OpenAPI, Burp, inventory),
> obligations and honest coverage, an MCP server for AI clients, export and recovery, historical intelligence
> (versions, diff, stale results, retests, task leases), a local browser workbench, and release engineering.
> Not independently security-reviewed. See [Status](docs/STATUS.md) for what is verified, and
> [CHANGELOG](CHANGELOG.md).

**RTIC is a local-first system of record for authorized security assessments.** It keeps the
scope, authorization, evidence, assessment coverage and change history of an engagement, so that a
human or any MCP-capable AI client can resume the work without the previous conversation.

Tools collect information. People and AI interpret it. RTIC preserves the evidence, decisions and
history that must outlive both. **RTIC performs no actions against targets.** It sends no requests, runs no
scanners, provides no shell, and has no exploitation features.

## What works today (verified)
- A local workspace (one SQLite file, owner-only permissions) and a `doctor` health check.
- Programs and engagements with a required authorization reference, status lifecycle and designated approvers.
- **Versioned scope** with human-only approval. Approved versions are immutable, and history is kept.
- **Deterministic scope classification** (`allow` / `deny` / `needs_review`) with matching rule IDs and
  reasons. Exclusions win, and ambiguous input (alternate IP encodings, IDNA tricks, userinfo, dot segments,
  encoded slashes) is never silently allowed. There is no DNS lookup and no network access.
- An append-only audit trail that includes denied attempts, for example an AI agent trying to approve scope.
- **Imports** of HAR files, OpenAPI 3.x and Swagger 2.0 definitions (JSON or YAML, local `$ref` only), Burp Suite
  *Save items* XML, and JSON/CSV endpoint inventories, with a `--dry-run` preview that runs the full pipeline.
  Operations declared in a definition are counted apart from observed traffic. The Burp adapter is verified
  against genuine Burp Suite Community 2026.3.3 exports ([details](docs/integrations/burp.md)). Secrets
  are redacted **before** storage. Every entry is classified against the approved scope, and out-of-scope entries are
  quarantined, never inventoried. Re-imports are idempotent.
- **Web inventory** (host → origin → operation → parameter names, GraphQL operations kept distinct) with provenance
  back to each source entry, redacted inert evidence, bounded relationship graph and full-text search.
- **Assessment obligations** from versioned, data-only control packs. Each obligation has five independent
  dimensions (applicability, execution, outcome, review, freshness) and records why it applies, is N/A or is unknown.
  Attempts are immutable. AI proposals change nothing until a human accepts them. Findings can only be confirmed with
  reviewed evidence.
- **Honest coverage:** execution completion and evidence-reviewed coverage with visible denominators, and unknown,
  N/A, blocked, stale and inconclusive counted separately. An empty denominator shows "not available", and there is no
  overall "security score".

- **MCP server for AI clients** (`rtic mcp serve --actor agent:<client>`, stdio). Clients read bounded, redacted
  context and submit proposals. They cannot approve, review, confirm, import or export anything. Verified with the
  official MCP Python SDK client, Claude Code 2.1.332 and Codex CLI 0.166.0
  ([client setup](docs/integrations/mcp-clients.md)).

- **What changed since last time:** each import records the observed state of every operation. `rtic import diff`
  explains what is new, changed or not re-observed. Conclusions on materially changed operations (a new parameter,
  a new authentication pattern such as an unauthenticated request, a new response type) become **stale** with a
  reason. A human confirms (retest needed) or dismisses the change as a false alarm, and a retest is a new attempt.
  Review tasks have bounded claim leases, so concurrent clients get exactly one winner.

- **Reports:** Markdown, JSON and CSV that state scope, sources, exclusions, unknowns, denominators, definitions
  and limitations, and keep *no issue observed*, *not assessed* and *inconclusive* apart. CSV is safe against
  spreadsheet formula injection.

- **Local workbench** (`rtic ui`): a loopback-only browser workbench for the same human actor. It has an overview
  where every number opens its records, a scope editor, inventory, relationships, the assessment matrix with
  bulk actions, an evidence library, findings, timeline and diff, a review queue, import, and reports and export.
  It is keyboard-first (Ctrl+K), has dark and light themes, and renders evidence as inert text. The
  relationship view draws a tree (asset → origin → operation → parameter). Open views update live when new
  imports, results or AI proposals arrive. It needs no
  build step and no extra dependency ([details](docs/phases/phase-6.md)).

- **Export and recovery:** a verifiable redacted engagement archive (`rtic export` / `restore`) and consistent
  workspace backups (`rtic backup` / `restore-backup`). Restores are checked for identical IDs, counts and evidence
  hashes.

## Roadmap (not implemented)
HTML report · research notebook · CI and release packaging.
See [docs/ROADMAP.md](docs/ROADMAP.md).

## Try the synthetic demo
```bash
scripts/demo.sh            # builds a labeled synthetic workspace in ~/.cache/rtic-demo, opens the workbench
scripts/demo.sh --reset    # start over (only ever deletes the marked demo directory)
```

## Install from a built wheel
```bash
uv build                                    # dist/rtic-<version>-py3-none-any.whl
pip install 'dist/rtic-<version>-py3-none-any.whl[openapi,burp,mcp]'   # extras are optional
rtic --version
```
Tested on Linux with Python 3.12, 3.13 and 3.14 (`scripts/install_check.sh`). macOS and Windows are not
tested yet.

## Quickstart
Prerequisites: Python ≥ 3.12 and [uv](https://docs.astral.sh/uv/).
```bash
cd rtic
uv sync --all-extras    # extras: mcp, openapi (PyYAML), burp (defusedxml)
uv run rtic init
uv run rtic program create "Synthetic Corp"
uv run rtic engagement create --program "Synthetic Corp" --name "Web A" \
  --objective "Assess app A" --owner me --authorization-ref "SOW-123"
ENG=<engagement id printed above>
uv run rtic scope draft $ENG --source-ref "contracts/sow-123.pdf" --prohibit "denial of service"
uv run rtic scope add-rule $ENG include '*.example.test'
uv run rtic scope add-rule $ENG exclude admin.example.test
uv run rtic scope show $ENG --version draft          # note the id and row_version
uv run rtic scope approve $ENG --version <draft id> --expected-version <row_version>
uv run rtic scope classify $ENG https://app.example.test/login     # allow
uv run rtic scope classify $ENG admin.example.test                 # deny (explicit exclusion)
uv run rtic import file $ENG fixtures/synthetic/web-a.har --dry-run   # preview, writes nothing
uv run rtic import file $ENG fixtures/synthetic/web-a.har
uv run rtic import file $ENG fixtures/synthetic/api-a.openapi.yaml --format openapi   # declared operations
uv run rtic import file $ENG fixtures/synthetic/web-a.burp.xml --format burp          # Burp "Save items"
uv run rtic inventory operations $ENG
uv run rtic inventory search $ENG graphql
uv run rtic pack install web-api && uv run rtic plan $ENG
uv run rtic obligation list $ENG --applicability applicable
uv run rtic coverage $ENG
uv run rtic import file $ENG fixtures/synthetic/web-a-revised.har   # one week later
uv run rtic import diff $ENG                    # what changed, and which conclusions are stale
uv run rtic change list $ENG --status open      # confirm or dismiss each change
uv run rtic report $ENG --output report.md      # Markdown report (also json, csv-obligations, csv-findings)
uv run rtic export $ENG --output eng.rticx      # redacted, verifiable archive
uv run rtic ui                                  # browser workbench; open the printed login link
uv run rtic watch $ENG ~/drop                   # auto-import new Burp/HAR/OpenAPI/nmap exports saved into ~/drop
uv run rtic import file $ENG scan.xml --format nmap && uv run rtic pack install network && uv run rtic plan $ENG --pack network
uv run rtic audit $ENG
```
Add `--json` to any command for machine-readable output. `scripts/smoke.sh` runs this flow end to end.

### Connect an AI client (MCP, stdio)
```json
{"mcpServers": {"rtic": {"command": "rtic", "args": ["mcp", "serve", "--actor", "agent:claude-code"]}}}
```
See [docs/MCP.md](docs/MCP.md) for the tool contract and [client setup](docs/integrations/mcp-clients.md).

## Privacy model
- All data stays local: `$RTIC_HOME` or `~/.local/share/rtic/workspaces/<name>/` (directories `0700`, database `0600`).
  RTIC makes no network calls, sends no telemetry, and needs no account or AI model.
- To uninstall, remove the package and delete that data directory.

## Limitations
- Single local OS user. The `--actor` identity is trusted local configuration, not authentication, and
  RTIC cannot protect against other processes running as the same user. See [THREAT_MODEL.md](docs/THREAT_MODEL.md).
- Scope classification describes whether proposed work is in scope. It **cannot** restrict external tools you run.
- Linux is the only tested platform.

## Documentation
[AGENTS.md](AGENTS.md) (start here to contribute) · [Product](docs/PRODUCT.md) ·
[Architecture](docs/ARCHITECTURE.md) · [Data model](docs/DATA_MODEL.md) ·
[Threat model](docs/THREAT_MODEL.md) · [Requirements](docs/REQUIREMENTS.md) ·
[Decisions](docs/decisions/) · [Testing](docs/TESTING.md) · [Benchmarks](docs/BENCHMARKS.md)

## License
Apache-2.0. See [LICENSE](LICENSE).
