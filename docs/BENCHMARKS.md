# Benchmarks

Measurements, not marketing. Re-run them after any change that affects startup or queries.

## Environment
- Intel Core i5-8350U (4 cores / 8 threads), 14 GB RAM, Linux 7.0, local SSD
- Python 3.14.4, SQLite 3.46.1

## Results (2026-11-29)
| Measure | Target (spec §15) | Measured | Method |
|---|---|---|---|
| Cold CLI start plus a trivial DB query | < 2 s | **0.32–0.35 s** wall (5 runs) | `/usr/bin/time .venv/bin/rtic --json engagement list` on an empty workspace |
| CLI process peak memory | < 150 MB | **~38 MB** max RSS | same command |
| Import time of the CLI module graph | n/a | ~0.2 s (`python -X importtime`), with typer and pydantic dominant | |
| HAR import, 10,000 entries (4.7 MB, 50 hosts, 800 operations, 4,800 parameters, all with planted secrets) | bounded memory | **9.6 s** (~1,040 entries/s), **78 MB** peak RSS | in-process `import_file`. Before the per-batch upsert and edge cache it was 15.1 s |
| Re-import of the same 10k content under a new key (all records known) | n/a | 10.2 s | evidence and source records are still written per entry (provenance) |
| `inventory operations --limit 200` on that workspace | p95 < 200 ms (query) | 0.33 s wall **including process start** (~0.3 s of it) | CLI end to end |
| `inventory search` on that workspace | p95 < 200 ms (query) | 0.32 s wall including process start | CLI end to end |

Reproduce the import benchmark with `uv run python scripts/bench_import.py 10000` (deterministic data, seed 1,
throwaway `RTIC_HOME`). The query timings above were taken manually with `/usr/bin/time` on the workspace
from that import.

## Not yet measured
The large synthetic benchmark (10k assets, 50k operations, 100k obligations) depends on the Phase 2–3
tables. The MCP read p95 depends on Phase 4. Neither has been measured, and no numbers are claimed.

## Phase 5 re-check (2026-11-29)
`scripts/bench_import.py` with subject versions and change detection: 10,000 HAR entries, 800 operations, 4,800
parameters → 9.66 s, 80 MB peak RSS (Phase 2: about 9.5 s, 78 MB). Version recording adds about 2%.
