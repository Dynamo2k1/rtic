# Contributing

1. Read [AGENTS.md](AGENTS.md). It covers the rules, commands and architecture for humans and coding agents alike.
2. Keep changes small and vertical, with tests first. While working, run
   `uv run pytest -q && uv run ruff check src tests scripts && uv run mypy`. Before proposing a change, commit
   it and run `scripts/ci.sh`. It tests a fresh clone on Python 3.12–3.14, builds and installs the wheel,
   audits dependencies and runs the browser tests. A change to the workbench needs the browser tests
   (`tests/browser/`) and a look at the screenshots they write.
3. Synthetic fixtures only (`*.test`, `*.example`, RFC 5737/3849 addresses). Never commit real captures,
   client data, databases or keys.
4. Do not add features that act on targets (network requests, scanners, shells). See ADR-0008.
5. Update `docs/STATUS.md`, `docs/REQUIREMENTS.md` and `CHANGELOG.md` in the same change.
6. Any decision that is hard to reverse gets an ADR in `docs/decisions/`.
7. New runtime dependencies need a reason. CI audits and inventories them (`scripts/release_audit.sh`), and
   their licences must be compatible with Apache-2.0 (docs/release/THIRD_PARTY.md). Pin GitHub Actions to commit
   SHAs.
8. Releases follow docs/release/CHECKLIST.md. Only the owner pushes, tags or publishes.
