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
echo "--- phase 5: conclude, import a revised capture, triage, retest, task lease ---"
LOGIN_OP=$(j inventory operations "$A" --method POST | python3 -c "import json,sys; print([o['id'] for o in json.load(sys.stdin)['result']['items'] if o['path']=='/api/login'][0])")
for O in $(j obligation list "$A" --subject "$LOGIN_OP" --applicability applicable | python3 -c "import json,sys; print(' '.join(o['id'] for o in json.load(sys.stdin)['result']['items']))"); do
  V=$(j obligation show "$A" "$O" | field "['row_version']")
  r obligation attempt "$A" "$O" no_issue_observed --summary "smoke" --expected-version "$V" >/dev/null
done
r import file "$A" fixtures/synthetic/web-a-revised.har | grep -E "^history"
r import diff "$A" | grep -E "operations:|MATERIAL|stale:"
CHG=$(j change list "$A" --status open | field "['items'][0]['id']")
r change dismiss "$A" "$CHG" --note "otp optional; not in tested flow" --expected-version 1 | grep -E "^status"
TSK=$(j task list "$A" --status available | field "['items'][0]['id']")
RTIC_ACTOR=agent:smoke-a uv run --offline -q rtic task claim "$A" "$TSK" | grep -E "^holder"
if RTIC_ACTOR=agent:smoke-b uv run --offline -q rtic task claim "$A" "$TSK" 2>/dev/null; then
  echo "FAIL: second claim won"; exit 1
fi
echo "second claim refused (one winner)"
echo "--- API definition and Burp imports ---"
r import file "$A" fixtures/synthetic/api-a.openapi.yaml --format openapi | grep -E "^accepted|^quarantined"
r import file "$A" fixtures/synthetic/api-b.swagger.json --format openapi --base-url https://legacy.example.test | grep -E "^accepted"
r import file "$A" fixtures/synthetic/web-a.burp.xml --format burp | grep -E "^accepted|^rejected"
j inventory operations "$A" --limit 200 | python3 -c "import json,sys; ops=json.load(sys.stdin)['result']['items']; d=[o for o in ops if o['declared_count'] and not o['observation_count']]; assert d, 'no declared-only operations'; print(len(d), 'declared-only operations')"
echo "--- reports ---"
r report "$A" --output "$RTIC_HOME/a.md"
r report "$A" --format csv-obligations --output "$RTIC_HOME/a.csv"
r report "$A" --output "$RTIC_HOME/a.html"
grep -q "^<!DOCTYPE html>" "$RTIC_HOME/a.html" && ! grep -qi "<script" "$RTIC_HOME/a.html" && echo "html report has no scripts"
r report "$A" --check
grep -q "## Limitations" "$RTIC_HOME/a.md" && echo "markdown report has limitations section"
echo "--- export and restore into an isolated workspace ---"
r export "$A" --output "$RTIC_HOME/a.rticx" | head -1
r --workspace restored init >/dev/null
RTIC_ACTOR=human:restorer uv run --offline -q rtic --workspace restored restore "$RTIC_HOME/a.rticx" | head -1
r doctor
echo "--- workbench (loopback only) ---"
UI_LOG="$RTIC_HOME/ui.log"
uv run --offline -q rtic ui > "$UI_LOG" 2>&1 &
UI_PID=$!
for _ in $(seq 1 100); do grep -q "open: " "$UI_LOG" && break; sleep 0.1; done
URL=$(grep -o 'http://127\.0\.0\.1:[0-9]*/login?token=[^ ]*' "$UI_LOG")
ORIGIN=${URL%%/login*}
[ "$(curl -s -o /dev/null -w '%{http_code}' "$ORIGIN/api/engagements")" = "401" ] || { echo "FAIL: API answered without a session"; kill $UI_PID; exit 1; }
[ "$(curl -s -c "$RTIC_HOME/jar" -o /dev/null -w '%{http_code}' "$URL")" = "303" ] || { echo "FAIL: login"; kill $UI_PID; exit 1; }
curl -s -b "$RTIC_HOME/jar" "$ORIGIN/api/engagements" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['ok'] and d['result']; print('workbench API ok:', len(d['result']), 'engagements')"
[ "$(curl -s -b "$RTIC_HOME/jar" -H 'Host: evil.test' -o /dev/null -w '%{http_code}' "$ORIGIN/api/engagements")" = "421" ] || { echo "FAIL: foreign Host accepted"; kill $UI_PID; exit 1; }
echo "foreign Host header refused (DNS rebinding)"
kill $UI_PID
grep -q "token=" <(grep -v "^open: " "$UI_LOG") && { echo "FAIL: token in server log"; exit 1; }
echo "SMOKE OK"
