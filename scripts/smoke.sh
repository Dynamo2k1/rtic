#!/usr/bin/env bash
# End-to-end CLI smoke test in a throwaway RTIC_HOME. Synthetic data only; no network use.
set -euo pipefail
cd "$(dirname "$0")/.."
RTIC_HOME="$(mktemp -d)"
export RTIC_HOME RTIC_ACTOR="human:smoke"
trap 'rm -rf "$RTIC_HOME"' EXIT
r() { uv run --offline -q rtic "$@"; }
j() { uv run --offline -q rtic --json "$@"; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin)['result']$1)"; }

r init
r program create "Synthetic Corp"
A=$(j engagement create --program "Synthetic Corp" --name "Web A" --objective "Assess app A" \
      --owner smoke --authorization-ref SOW-SYN-1 | field "['id']")
B=$(j engagement create --program "Synthetic Corp" --name "Web B" --objective "Assess app B" \
      --owner smoke --authorization-ref SOW-SYN-2 | field "['id']")
r scope draft "$A" --source-ref fixtures/scope.md --prohibit "denial of service" >/dev/null
r scope add-rule "$A" include '*.example.test'
r scope add-rule "$A" include 192.0.2.0/24 --ports 443
r scope add-rule "$A" exclude admin.example.test
DRAFT=$(j scope show "$A" --version draft | field "['id']")
RV=$(j scope show "$A" --version draft | field "['row_version']")
r scope approve "$A" --version "$DRAFT" --expected-version "$RV"
echo "--- classify (each call is a new process: state persisted) ---"
for t in app.example.test https://admin.example.test/ 192.0.2.7:443 192.0.2.7 http://127.1/; do
  printf '%-28s %s\n' "$t" "$(j scope classify "$A" "$t" | field "['decision']")"
done
printf '%-28s %s\n' "B: app.example.test" "$(j scope classify "$B" app.example.test | field "['decision']")"
echo "--- agent approval attempt (must be denied) ---"
r scope draft "$A" >/dev/null
D2=$(j scope show "$A" --version draft | field "['id']")
if RTIC_ACTOR=agent:smoke-client uv run --offline -q rtic scope approve "$A" --version "$D2" --expected-version 1; then
  echo "FAIL: agent approved scope"; exit 1
fi
echo "--- import, plan, coverage ---"
r import file "$A" fixtures/synthetic/web-a.har --dry-run | head -1
r import file "$A" fixtures/synthetic/web-a.har | head -1
r pack install web-api
r plan "$A" | grep -E "created|applicability"
r coverage "$A" | grep -E "execution completion|evidence-reviewed"
echo "--- export and restore into an isolated workspace ---"
r export "$A" --output "$RTIC_HOME/a.rticx" | head -1
r --workspace restored init >/dev/null
RTIC_ACTOR=human:restorer uv run --offline -q rtic --workspace restored restore "$RTIC_HOME/a.rticx" | head -1
r doctor
echo "SMOKE OK"
