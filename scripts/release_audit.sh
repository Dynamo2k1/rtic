#!/usr/bin/env bash
# Release audit (spec §15/§16 release gate): known-vulnerability check, SBOM and licence inventory
# for the RUNTIME dependency set (uv.lock, all extras, no dev tools), plus npm audit of the dev-only
# browser-test packages.
#
#   scripts/release_audit.sh path/to/rtic.whl [outdir]      (default outdir: dist/audit)
#
# Network use: pip-audit queries the PyPI vulnerability service with public package names and
# versions only, and npm audit sends tests/browser/package-lock.json to the npm registry. The tools
# run through uvx (pinned versions) and are never added to the project.
set -euo pipefail

WHEEL=$(realpath "${1:?usage: release_audit.sh path/to/rtic.whl [outdir]}")
REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT=$(realpath -m "${2:-$REPO/dist/audit}")
PIP_AUDIT="pip-audit==2.9.0"
CYCLONEDX="cyclonedx-bom==7.1.0"
mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== runtime environment from uv.lock (hash-checked) + wheel"
( cd "$REPO" && uv export -q --frozen --format requirements-txt --no-dev --all-extras \
    --no-emit-project -o "$WORK/requirements.txt" )
uv venv -q "$WORK/venv"
uv pip install -q --python "$WORK/venv/bin/python" --require-hashes -r "$WORK/requirements.txt"
uv pip install -q --python "$WORK/venv/bin/python" --no-deps "$WHEEL"
cp "$WORK/requirements.txt" "$OUT/runtime-requirements.txt"

echo "== known vulnerabilities (pip-audit, PyPI advisory data)"
set +e
uvx -q --from "$PIP_AUDIT" pip-audit --requirement "$WORK/requirements.txt" --require-hashes \
  --disable-pip --progress-spinner off --format json --output "$OUT/pip-audit.json"
AUDIT_RC=$?
set -e
python3 - "$OUT/pip-audit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
deps = d.get("dependencies", d if isinstance(d, list) else [])
vulns = [(x["name"], x["version"], v["id"], ",".join(v.get("fix_versions", []))) for x in deps for v in x.get("vulns", [])]
print(f"audited {len(deps)} packages; {len(vulns)} known vulnerabilities")
for name, ver, vid, fix in vulns:
    print(f"  {name} {ver}: {vid} (fixed in: {fix or 'none'})")
PY

echo "== SBOM (CycloneDX JSON) of the installed runtime environment"
uvx -q --from "$CYCLONEDX" cyclonedx-py environment --output-format JSON --output-reproducible \
  --mc-type application --output-file "$OUT/sbom.cdx.json" "$WORK/venv/bin/python"
# Drop local file:// references (the wheel's path on the build machine) before the SBOM is published.
python3 - "$OUT/sbom.cdx.json" <<'PY'
import json, sys
path = sys.argv[1]
doc = json.load(open(path))
def scrub(node):
    if isinstance(node, dict):
        refs = node.get("externalReferences")
        if isinstance(refs, list):
            node["externalReferences"] = [r for r in refs if not str(r.get("url", "")).startswith("file://")]
        for value in node.values():
            scrub(value)
    elif isinstance(node, list):
        for value in node:
            scrub(value)
scrub(doc)
with open(path, "w") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
print("sbom components:", len(doc.get("components", [])), "spec", doc.get("specVersion"))
PY

echo "== licences (installed metadata)"
"$WORK/venv/bin/python" - "$OUT/licenses.md" <<'PY'
import sys
from importlib.metadata import distributions

rows = []
for d in sorted(distributions(), key=lambda x: x.metadata["Name"].lower()):
    m = d.metadata
    lic = m.get("License-Expression") or ""
    if not lic:
        classifiers = [c.split("::")[-1].strip() for c in m.get_all("Classifier") or [] if c.startswith("License ::")]
        lic = "; ".join(classifiers) or (m.get("License") or "").splitlines()[0][:80] if (m.get("License") or classifiers) else "UNKNOWN"
    rows.append((m["Name"], m["Version"], lic or "UNKNOWN"))
with open(sys.argv[1], "w") as fh:
    fh.write("| Package | Version | Licence (from package metadata) |\n|---|---|---|\n")
    for r in rows:
        fh.write(f"| {r[0]} | {r[1]} | {r[2]} |\n")
unknown = [r for r in rows if r[2] in ("UNKNOWN", "")]
print(f"{len(rows)} distributions; licence metadata missing for: {[r[0] for r in unknown] or 'none'}")
PY

echo "== dev-only browser-test packages (npm audit)"
if [ -f "$REPO/tests/browser/package-lock.json" ] && command -v npm >/dev/null; then
  ( cd "$REPO/tests/browser" && npm audit --json > "$OUT/npm-audit.json" 2>/dev/null || true )
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); m=d.get('metadata',{}).get('vulnerabilities',{}); print('npm audit:', m)" "$OUT/npm-audit.json"
else
  echo "npm or lockfile missing; skipped"
fi
echo "outputs in $OUT"
exit "$AUDIT_RC"
