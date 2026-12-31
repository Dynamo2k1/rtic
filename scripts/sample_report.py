"""Build docs/examples/report.html from the synthetic demo (no real data, no network).

    RTIC_HOME=$(mktemp -d) uv run python scripts/sample_report.py docs/examples/report.html

Refuses to run without RTIC_HOME, so it can never touch a real workspace by accident.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from rtic.application import obligations as obl
from rtic.application import reports, scanner_results
from rtic.application.context import ServiceContext, open_context
from rtic.storage.paths import workspace_paths

FINDINGS = {
    "WEBAPI-AUTHZ-OBJECT": obl.FindingInput(
        title="Synthetic: any user can read another user's items",
        description="GET /api/items/{id} returns items that belong to other accounts.",
        impact="Every signed-in user can read the items of every other user.",
        remediation="Check on the server that the item belongs to the signed-in user.",
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        cwe_id="CWE-639",
    ),
    "WEBAPI-GRAPHQL-EXPOSURE": obl.FindingInput(
        title="Synthetic: GraphQL accepts very expensive queries",
        description="Nested queries are run without a depth or cost limit.",
        impact="One client can slow the service down for everybody.",
        remediation="Limit query depth and cost, and reject queries above the limit.",
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N",
        cwe_id="CWE-770",
    ),
}


def attempt(
    c: ServiceContext, eid: str, o: dict[str, object], outcome: str, summary: str, evidence: str
) -> dict[str, object]:
    a = obl.AttemptInput.model_validate(
        {"outcome": outcome, "summary": summary, "evidence_ids": [evidence]}
    )
    r = obl.record_attempt(c, eid, str(o["id"]), a, int(str(o["row_version"])))
    return obl.review_obligation(c, eid, str(o["id"]), "accepted", "synthetic", r["row_version"])


def main() -> int:
    if not os.environ.get("RTIC_HOME") or len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    seed = Path(__file__).with_name("seed_demo.py")
    subprocess.run([sys.executable, str(seed), "--workspace", "demo"], check=True)  # noqa: S603
    c = open_context(workspace_paths("demo"), "human:demo-operator")
    eid = c.conn.execute("SELECT engagement_id FROM finding LIMIT 1").fetchone()[0]
    evidence = c.conn.execute(
        "SELECT id FROM evidence_artifact WHERE engagement_id = ? AND kind = 'http_exchange'"
        " ORDER BY id LIMIT 1",
        (eid,),
    ).fetchone()[0]
    todo = dict(FINDINGS)
    items = obl.list_obligations(c, eid, limit=200)["items"]
    for i, o in enumerate(x for x in items if x["state"] in ("open", "stale")):
        control = str(o["control_id"])
        if o["state"] == "open" and control in todo:
            r = attempt(c, eid, o, "issue_observed", "Synthetic: the issue was observed.", evidence)
            draft = todo.pop(control).model_copy(
                update={"attempt_ids": [r["deciding_attempt_id"]], "evidence_ids": [evidence]}
            )
            f = obl.create_finding(c, eid, draft)
            obl.review_finding(c, eid, f["id"], "confirmed", "synthetic", f["row_version"])
        elif i % 9 == 4 and o["state"] == "open":
            obl.set_execution(
                c, eid, o["id"], "blocked", o["row_version"], blocker="Synthetic: no second account"
            )
        elif i % 9 != 7:
            attempt(c, eid, o, "no_issue_observed", "Synthetic: no issue observed.", evidence)
    for item in obl.list_findings(c, eid):
        if str(item["title"]).startswith("Synthetic: verbose") and item["status"] == "draft":
            f = obl.get_finding(c, eid, item["id"])
            f = obl.update_finding(
                c,
                eid,
                f["id"],
                obl.FindingUpdate(
                    description="Malformed feedback returns a stack trace.",
                    impact="An attacker learns framework versions and file paths.",
                    remediation="Return a generic error and log the details on the server.",
                    severity="low",
                    severity_basis="Only version numbers and paths are shown.",
                ),
                f["row_version"],
            )
            obl.review_finding(c, eid, f["id"], "confirmed", "synthetic", f["row_version"])
    fixed = next(
        o
        for o in obl.list_obligations(c, eid, limit=200)["items"]
        if o["outcome"] == "issue_observed" and o["path"] == "/api/feedback"
    )
    retest = obl.AttemptInput.model_validate(
        {
            "outcome": "no_issue_observed",
            "summary": "Synthetic: malformed feedback returns a generic error in build 2.4.1.",
            "evidence_ids": [evidence],
            "retest": True,
        }
    )
    r = obl.record_attempt(c, eid, fixed["id"], retest, fixed["row_version"])
    obl.review_obligation(c, eid, fixed["id"], "accepted", "synthetic", r["row_version"])
    low = scanner_results.list_results(c, eid, severity="informational")["items"]
    scanner_results.dismiss(c, eid, [x["id"] for x in low], "Synthetic: accepted by the owner")
    reports.write_report(c, eid, Path(sys.argv[1]), "html", overwrite=True)
    c.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
