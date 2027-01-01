# RTIC: Red Team Intelligence Core

[![M8ven Score](https://m8ven.ai/badge/mcp/dynamo2k1-rtic-desqph?v=9cd9742a19e756b28053152309045829)](https://m8ven.ai/mcp/dynamo2k1-rtic-desqph?s=readme)

**The record of an authorized security assessment: what was allowed, what was tested, what was not, and who
accepted each result.** RTIC runs on your computer, works with the tools you already use, and gives AI agents a
shared memory in which only people approve results.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/img/surface-map-light.png">
  <img alt="The surface map in the RTIC workbench: a tree from the engagement over hosts and services to operations and findings. Each record shows how many of its checks are reviewed." src="docs/img/surface-map-dark.png">
</picture>

Try it with synthetic data. You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/Dynamo2k1/rtic && cd rtic && uv sync --all-extras && scripts/demo.sh
```

## What it does
1. **Import** what your tools saved: HAR, Burp, OpenAPI, nmap, Nessus, SharpHound, Nuclei, ffuf, httpx, subfinder, Prowler,
   or a CSV or JSON list. RTIC checks every entry against the approved scope and removes secrets before it stores anything.
2. **Plan** with control packs for web APIs, networks, Active Directory and cloud accounts. RTIC says for each place
   whether a check applies, does not apply, or is undecided, and why.
3. **Record** attempts, with evidence. When the target changes, the results that depend on it become stale.
4. **Report** in one HTML file that opens offline: findings with CVSS, coverage charts, what was *not* tested and why,
   and retests beside the original result. See the [sample report](docs/examples/report.html) (download it to view).

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/img/report-light.png">
  <img alt="The first page of the sample report: three confirmed findings, and 51 of 84 applicable checks with an accepted result." src="docs/img/report-dark.png" width="720">
</picture>

## What it refuses to do
- **RTIC never touches a target.** It sends no requests, starts no scanner and has no shell.
- **An AI agent cannot approve scope, accept a result or confirm a finding.** It reads through
  [MCP](docs/MCP.md) and makes proposals. People decide. The code enforces this, not a prompt.
- **A scanner result is not a finding**, and a result missing from a later scan is not a fix.
- **There is no security score.** Every number shows what it is out of, and "undecided" is a number too.

RTIC is alpha software (v0.1.0; the features above include unreleased work on `main`) and has had no independent
security review. [Status](docs/STATUS.md) says what is verified, and the [changelog](CHANGELOG.md) what is new.

## Features
- **Scope:** versioned rules that only a person can approve, and an answer (*allow*, *deny*, *needs review*) with its
  reasons for any target. Unclear input is never allowed silently.
- **Evidence:** redacted before storage, linked to its source file, safe to import twice. Burp and nmap imports are
  tested with files from the real tools; the others so far with synthetic files and short published samples.
- **Assessment:** five separate facts per check (applies, done, outcome, reviewed, still current). Attempts cannot be
  edited, only repeated. An attempt can quote its proof: RTIC refuses words that are not in the stored evidence.
- **Checklists:** see your plan as OWASP WSTG 4.2, ASVS 5.0.0 or the API Security Top 10, including every item that
  nobody planned.
- **Changes:** `rtic import diff` explains what is new or changed since the last import, and which results are stale.
- **Workbench:** `rtic ui` opens a local browser app: overview, surface map, coverage map, matrix, evidence,
  scanner results, findings, timeline and review queue. It works by keyboard and has dark and light themes.
- **AI clients:** tested with Claude Code and Codex CLI ([setup](docs/integrations/mcp-clients.md)). Several agents can
  share one record, with leases so that two never take the same task.
- **Retests:** each confirmed finding shows its original result beside the latest retest, and who accepted its risk until
  when.
- **Reports and export:** HTML, Markdown, JSON, spreadsheet-safe CSV, and a checked archive that restores elsewhere.
  `rtic report <engagement> --check` lists what to settle before you send one.

Next: more control packs and more importers. See the [roadmap](docs/ROADMAP.md).

## The demo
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
uv run rtic checklist $ENG wstg --missing        # WSTG 4.2 tests that nobody planned (also asvs, api-top-10)
uv run rtic import file $ENG fixtures/synthetic/web-a-revised.har   # one week later
uv run rtic import diff $ENG                    # what changed, and which conclusions are stale
uv run rtic change list $ENG --status open      # confirm or dismiss each change
uv run rtic brief $ENG                          # accepted results, open work and next steps
uv run rtic report $ENG --check                 # what to settle before sending a report
uv run rtic report $ENG --output report.html    # also markdown, json, csv-obligations, csv-findings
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
