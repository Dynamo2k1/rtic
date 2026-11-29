#!/usr/bin/env bash
# Clean-install check (spec §14 Phase 7 gate): install a built wheel into a brand-new virtual
# environment and exercise the INSTALLED rtic from outside the repository, so nothing can be
# imported from src/ by accident.
#
#   scripts/install_check.sh dist/rtic-*.whl [python-version]
#   UV_OFFLINE=1 scripts/install_check.sh ...   # install from the local uv cache only
#
# Dependencies come from uv.lock (hash-checked), so the check is reproducible.
#
# Uses a throwaway RTIC_HOME and synthetic fixtures. Touches nothing outside its temp directory.
set -euo pipefail

WHEEL=$(realpath "${1:?usage: install_check.sh path/to/rtic.whl [python]}")
PYVER=${2:-3.14}
REPO=$(cd "$(dirname "$0")/.." && pwd)
FIX="$REPO/fixtures/synthetic"
WORK=$(mktemp -d)
trap 'kill "${UI_PID:-}" 2>/dev/null || true; rm -rf "$WORK"' EXIT
cd "$WORK"

echo "== fresh venv (Python $PYVER) and wheel install"
uv venv -q --python "$PYVER" "$WORK/venv"
# Exactly the locked, hash-pinned runtime dependencies (no dev tools), then the wheel itself.
( cd "$REPO" && uv export -q --frozen --format requirements-txt --no-dev --all-extras \
    --no-emit-project -o "$WORK/requirements.txt" )
uv pip install -q --python "$WORK/venv/bin/python" --require-hashes -r "$WORK/requirements.txt"
uv pip install -q --python "$WORK/venv/bin/python" --no-deps "$WHEEL"
echo "installed $(grep -c '==' "$WORK/requirements.txt") locked dependencies + $(basename "$WHEEL")"
RTIC="$WORK/venv/bin/rtic"
"$WORK/venv/bin/python" -c "import rtic, sys; assert '/site-packages/' in rtic.__file__, rtic.__file__; print('imported from', rtic.__file__)"
"$RTIC" --version

export RTIC_HOME="$WORK/home" RTIC_ACTOR="human:install-check"
unset RTIC_WORKSPACE
j() { "$RTIC" --json "$@" | "$WORK/venv/bin/python" -c "import json,sys; d=json.load(sys.stdin); assert d['ok'], d; print(json.dumps(d['result']))"; }
field() { "$WORK/venv/bin/python" -c "import json,sys; print(json.load(sys.stdin)$1)"; }

echo "== CLI workflow from the installed package"
"$RTIC" init >/dev/null
"$RTIC" program create "Synthetic Corp" >/dev/null
ENG=$(j engagement create --program "Synthetic Corp" --name "Install check" --objective "SYNTHETIC" \
  --owner checker --authorization-ref SOW-SYN | field "['id']")
"$RTIC" scope draft "$ENG" --source-ref fixtures/scope.md >/dev/null
"$RTIC" scope add-rule "$ENG" include '*.example.test' >/dev/null
"$RTIC" scope add-rule "$ENG" exclude admin.example.test >/dev/null
DRAFT=$(j scope show "$ENG" --version draft)
"$RTIC" scope approve "$ENG" --version "$(echo "$DRAFT" | field "['id']")" \
  --expected-version "$(echo "$DRAFT" | field "['row_version']")" >/dev/null
j import file "$ENG" "$FIX/web-a.har" | field "['accepted']" | sed 's/^/har accepted: /'
j import file "$ENG" "$FIX/api-a.openapi.yaml" --format openapi | field "['accepted']" | sed 's/^/openapi accepted: /'
j import file "$ENG" "$FIX/web-a.burp.xml" --format burp | field "['accepted']" | sed 's/^/burp accepted: /'
"$RTIC" pack install web-api >/dev/null
j plan "$ENG" | field "['created']" | sed 's/^/obligations planned: /'
j coverage "$ENG" | field "['applicable']" | sed 's/^/applicable: /'
"$RTIC" report "$ENG" --output "$WORK/report.md" >/dev/null && grep -q "## Limitations" "$WORK/report.md"
"$RTIC" export "$ENG" --output "$WORK/e.rticx" >/dev/null
"$RTIC" doctor | grep -E "^schema|^integrity"

echo "== MCP stdio handshake against the installed server"
"$WORK/venv/bin/python" - "$RTIC" "$ENG" <<'PY'
import asyncio, os, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main() -> None:
    # stdio clients start servers with a minimal environment; pass RTIC_HOME explicitly, as
    # docs/integrations/mcp-clients.md tells client configurations to do.
    params = StdioServerParameters(
        command=sys.argv[1],
        args=["mcp", "serve", "--actor", "agent:install-check"],
        env={"RTIC_HOME": os.environ["RTIC_HOME"], "PATH": os.environ.get("PATH", "")},
    )
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        tools = await s.list_tools()
        res = await s.call_tool("list_engagements", {})
        assert not res.is_error, res
        print(f"mcp: {len(tools.tools)} tools; list_engagements ok")

asyncio.run(main())
PY

echo "== workbench login from the installed package"
"$RTIC" ui > "$WORK/ui.log" 2>&1 &
UI_PID=$!
for _ in $(seq 1 100); do grep -q "open: " "$WORK/ui.log" && break; sleep 0.1; done
URL=$(grep -o 'http://127\.0\.0\.1:[0-9]*/login?token=[^ ]*' "$WORK/ui.log")
ORIGIN=${URL%%/login*}
curl -s -c "$WORK/jar" -o /dev/null "$URL"
curl -s -b "$WORK/jar" "$ORIGIN/js/app.mjs" | head -c 60 | grep -q "Workbench shell" && echo "static assets served from the wheel"
curl -s -b "$WORK/jar" "$ORIGIN/api/engagements" | grep -q '"ok": true' && echo "workbench API ok"
kill "$UI_PID"

echo "INSTALL CHECK OK (Python $PYVER)"
