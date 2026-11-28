# Contributing

1. Read [AGENTS.md](AGENTS.md). It covers the rules, commands and architecture for humans and coding agents alike.
2. Keep changes small and vertical, with tests first. Run `uv run pytest -q && uv run ruff check src tests && uv run mypy`.
3. Synthetic fixtures only (`*.test`, `*.example`, RFC 5737/3849 addresses). Never commit real captures,
   client data, databases or keys.
4. Do not add features that act on targets (network requests, scanners, shells). See ADR-0008.
5. Update `docs/STATUS.md`, `docs/REQUIREMENTS.md` and `CHANGELOG.md` in the same change.
6. Any decision that is hard to reverse gets an ADR in `docs/decisions/`.
