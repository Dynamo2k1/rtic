#!/usr/bin/env bash
# Local equivalent of .github/workflows/ci.yml. Runs against a FRESH CLONE of HEAD, so files that
# are uncommitted or ignored by .gitignore cannot make a broken commit look healthy.
#
#   scripts/ci.sh                 # everything that is available on this machine
#   SKIP_BROWSER=1 scripts/ci.sh  # without the Chrome tests
#   PYTHONS="3.12 3.14" scripts/ci.sh
#
# Commit first: uncommitted changes are reported and NOT tested.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
PYTHONS=${PYTHONS:-"3.12 3.13 3.14"}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
step() { printf '\n== %s\n' "$*"; }

if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
  echo "note: uncommitted changes exist; CI tests the committed HEAD only:"
  git -C "$REPO" status --short | head -20
fi
step "fresh clone of $(git -C "$REPO" rev-parse --short HEAD)"
git clone -q "$REPO" "$WORK/src"
cd "$WORK/src"

step "lockfile is current"
uv lock --check

for py in $PYTHONS; do
  step "Python $py: sync, lint, types, tests"
  export UV_PROJECT_ENVIRONMENT="$WORK/venv-$py"
  uv sync -q --locked --all-extras --python "$py"
  uv run -q --python "$py" ruff check src tests scripts
  uv run -q --python "$py" ruff format --check src tests scripts
  uv run -q --python "$py" mypy
  uv run -q --python "$py" pytest -q -ra -p no:cacheprovider
done

step "smoke (CLI end-to-end and workbench login)"
scripts/smoke.sh | tail -3

step "build wheel and sdist"
uv build -q -o "$WORK/dist"
ls -1 "$WORK/dist"

for py in $PYTHONS; do
  step "clean install from the wheel (Python $py)"
  scripts/install_check.sh "$WORK"/dist/*.whl "$py" | tail -1
done

step "dependency audit, SBOM, licences"
scripts/release_audit.sh "$WORK"/dist/*.whl "$WORK/audit" | grep -E "audited|sbom|licence|npm audit|distributions"

if [ -z "${SKIP_BROWSER:-}" ] && command -v node >/dev/null; then
  step "workbench in Chrome"
  (cd tests/browser && npm ci -s --ignore-scripts && node run.mjs | tail -1)
fi

echo
echo "CI OK ($(git rev-parse --short HEAD))"
