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

## Not yet measured
The large synthetic benchmark (10k assets, 50k operations, 100k obligations) depends on the Phase 2–3
tables. The MCP read p95 depends on Phase 4. Neither has been measured, and no numbers are claimed.
