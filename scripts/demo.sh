#!/usr/bin/env bash
# Synthetic demo (spec §12: clearly labeled, isolated database, one-command reset).
#
#   scripts/demo.sh            create the demo if missing, then open the workbench on it
#   scripts/demo.sh --reset    delete the demo data and recreate it, then open the workbench
#   scripts/demo.sh --seed-only  create or reset without starting the workbench
#
# The demo lives in its own RTIC_HOME (default ~/.cache/rtic-demo, override with RTIC_DEMO_HOME),
# never in your real workspace. --reset deletes only a directory that carries the demo marker
# file, so it cannot remove real data even if the variable is set wrongly.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
DEMO_HOME=${RTIC_DEMO_HOME:-"${XDG_CACHE_HOME:-$HOME/.cache}/rtic-demo"}
MARKER="$DEMO_HOME/.rtic-synthetic-demo"
RESET=0
SERVE=1
for arg in "$@"; do
  case "$arg" in
    --reset) RESET=1 ;;
    --seed-only) SERVE=0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$RESET" = 1 ] && [ -e "$DEMO_HOME" ]; then
  if [ ! -f "$MARKER" ]; then
    echo "refusing to reset $DEMO_HOME: it is not a demo directory (no $MARKER)" >&2
    exit 3
  fi
  rm -rf "$DEMO_HOME"
  echo "demo data removed"
fi

if [ ! -f "$MARKER" ]; then
  if [ -e "$DEMO_HOME" ] && [ -n "$(ls -A "$DEMO_HOME" 2>/dev/null)" ]; then
    echo "refusing to use $DEMO_HOME: it exists and is not a demo directory" >&2
    exit 3
  fi
  mkdir -p "$DEMO_HOME"
  chmod 700 "$DEMO_HOME"
  echo "RTIC synthetic demo data. Safe to delete. Created $(date -u +%FT%TZ)." > "$MARKER"
  ( cd "$REPO" && RTIC_HOME="$DEMO_HOME" uv run -q python scripts/seed_demo.py --workspace demo ) \
    > "$DEMO_HOME/seed.json"
  echo "synthetic demo created in $DEMO_HOME"
fi

if [ "$SERVE" = 1 ]; then
  cd "$REPO"
  echo "starting the workbench on the SYNTHETIC demo (Ctrl+C to stop; --reset to start over)"
  RTIC_HOME="$DEMO_HOME" RTIC_ACTOR=human:demo-operator exec uv run -q rtic --workspace demo ui
fi
