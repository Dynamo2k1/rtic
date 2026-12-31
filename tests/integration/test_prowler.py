"""Prowler: a cloud account becomes a small set of subjects; every verdict keeps its meaning."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import helpers
from rtic.application import imports as imp
from rtic.application import inventory
from rtic.application import obligations as obl
from rtic.application import scanner_results as sr
from rtic.application.context import ServiceContext
from rtic.application.watch import detect_format
from rtic.errors import ValidationFailed
from rtic.evidence.quotes import check_quote
from rtic.ingestion.prowler import ProwlerAdapter, area_of

FIX = Path(__file__).parents[2] / "fixtures" / "synthetic" / "prowler-a.ocsf.json"
ACCOUNT = "aws:111122223333"


def workspace(*accounts: str) -> tuple[ServiceContext, str]:
    from rtic.application import scope as scope_svc

    c = helpers.ctx(helpers.workspace())
    eng = helpers.engagement(c)
    scope_svc.create_draft(c, eng.id, scope_svc.DraftFields(source_ref="doc"))
    for a in accounts or (ACCOUNT,):
        scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="include", kind="asset_id", value=a))
    d = scope_svc.get_version(c, eng.id, "draft")
    scope_svc.approve(c, eng.id, d.id, d.row_version)
    return c, eng.id


def rows() -> list[dict[str, Any]]:
    return json.loads(FIX.read_text())  # type: ignore[no-any-return]


def load(
    c: ServiceContext, eid: str, tmp_path: Path, edit: Callable[[list[dict[str, Any]]], Any]
) -> dict[str, Any]:
    data = rows()
    edit(data)
    p = tmp_path / "later.ocsf.json"
    p.write_text(json.dumps(data))
    return imp.import_file(c, eid, p, adapter="prowler")


def results(c: ServiceContext, eid: str) -> dict[str, dict[str, Any]]:
    return {r["rule_id"]: r for r in sr.list_results(c, eid, limit=100)["items"]}


def entities(c: ServiceContext, eid: str) -> dict[str, dict[str, Any]]:
    return {e["object_type"]: e for e in inventory.list_entities(c, eid)["items"]}


def evidence(c: ServiceContext, kind: str) -> list[dict[str, Any]]:
    q = "SELECT content FROM evidence_artifact WHERE kind = ? ORDER BY rowid"
    return [json.loads(r[0]) for r in c.conn.execute(q, (kind,))]


def test_only_a_failed_check_is_a_result() -> None:
    c, eid = workspace()
    s = imp.import_file(c, eid, FIX, adapter="prowler")
    assert (s["accepted"], s["rejected"], s["quarantined"]) == (9, 0, 0)
    got = results(c, eid)
    assert set(got) == {
        "s3_bucket_public_access",
        "iam_root_mfa_enabled",
        "iam_user_accesskey_unused",
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
    }
    r = got["s3_bucket_public_access"]
    assert (r["severity"], r["asset"], r["status"]) == ("critical", ACCOUNT, "new")
    assert r["target"].endswith("arn:aws:s3:::synthetic-exports") and ACCOUNT in r["target"]
    verdicts = [e["check"]["verdict"] for e in evidence(c, "cloud_check")]
    assert verdicts.count("pass") == 4 and verdicts.count("manual") == 1
    assert any("1 check(s) need a person" in w for w in s["warnings"])
    assert obl.list_findings(c, eid) == []


def test_a_muted_failure_is_still_a_failure() -> None:
    c, eid = workspace()
    s = imp.import_file(c, eid, FIX, adapter="prowler")
    r = results(c, eid)["iam_user_accesskey_unused"]
    assert r["status"] == "new"
    detail = sr.get_result(c, eid, r["id"])
    content = json.loads(
        c.conn.execute(
            "SELECT content FROM evidence_artifact WHERE id = ?", (detail["evidence"][0],)
        ).fetchone()[0]
    )
    assert content["result"]["muted_in_tool"] == "yes"
    assert detail["title"] == "Failed check: Unused access keys are disabled"
    assert detail["description"].startswith("Muted in prowler")
    assert any("1 failed check(s) were muted" in w for w in s["warnings"])


def test_an_account_is_a_few_subjects_and_a_missing_area_stays_visible() -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="prowler")
    got = entities(c, eid)
    assert set(got) == {"account", "storage", "database", "network", "compute", "keys"}
    flags = {k: v["attributes"].get("resources_reported") for k, v in got.items()}
    assert flags["storage"] is True and flags["network"] is True and flags["compute"] is True
    assert flags["database"] is None and flags["keys"] is None  # not reported is not "none"
    assert ACCOUNT in got["storage"]["name"]


def test_the_cloud_pack_plans_one_obligation_per_topic() -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="prowler")
    obl.install_builtin(c, "cloud")
    plan = obl.generate_plan(c, eid, "cloud")
    items = obl.list_obligations(c, eid, limit=200)["items"]
    assert plan["created"] == len(items) <= 30
    assert plan["by_applicability"]["not_applicable"] == 0
    by = {(o["control_id"], o["applicability"]) for o in items}
    assert ("CLOUD-STORAGE-PUBLIC", "applicable") in by
    assert ("CLOUD-DATABASE-EXPOSURE", "unknown") in by
    assert ("CLOUD-IDENTITY-MFA", "applicable") in by


def test_a_passed_check_can_be_quoted_as_proof() -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="prowler")
    storage = entities(c, eid)["storage"]["id"]
    ids = inventory.get_record(c, eid, storage)["evidence"]
    texts = [
        c.conn.execute("SELECT content FROM evidence_artifact WHERE id = ?", (i,)).fetchone()[0]
        for i in ids
    ]
    assert len(texts) == 3  # the two S3 passes and the S3 failure
    assert any(
        check_quote("synthetic-logs blocks public access", t, truncated=False) == "matched"
        for t in texts
    )


def test_resource_configuration_and_owners_never_reach_the_database(tmp_path: Path) -> None:
    c, eid = workspace()
    load(c, eid, tmp_path, lambda d: d[0].update(message="token=Zx9-seeded-Secret-5512 is public"))
    dump = "\n".join(c.conn.iterdump())
    for secret in ("synthetic-Value-7731", "jane@corp", "Zx9-seeded", "DB_PASSWORD"):
        assert secret not in dump


def test_a_later_pass_is_shown_and_closes_nothing(tmp_path: Path) -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="prowler")
    s = load(c, eid, tmp_path, lambda d: d[0].update(status_code="PASS", message="now private"))
    assert any("1 result(s) from earlier imports pass in this file" in w for w in s["warnings"])
    r = results(c, eid)["s3_bucket_public_access"]
    assert r["status"] == "new" and r["in_latest_import"] is False
    later = sr.get_result(c, eid, r["id"])["passed_later"]
    assert len(later) == 1 and later[0]["evidence_id"].startswith("evd_")
    other = results(c, eid)["iam_root_mfa_enabled"]
    assert sr.get_result(c, eid, other["id"])["passed_later"] == []


def test_a_smaller_scan_makes_nothing_stale(tmp_path: Path) -> None:
    c, eid = workspace()
    imp.import_file(c, eid, FIX, adapter="prowler")
    s = load(c, eid, tmp_path, lambda d: d.__delitem__(slice(0, 3)))  # no storage rows
    assert s["history"]["material_changes"] == 0
    assert entities(c, eid)["storage"]["attributes"]["resources_reported"] is True


def test_an_account_outside_the_scope_is_quarantined_with_the_rule_it_needs() -> None:
    c, eid = workspace("aws:999999999999")
    s = imp.import_file(c, eid, FIX, adapter="prowler")
    assert (s["accepted"], s["quarantined"]) == (0, 9) and entities(c, eid) == {}
    hints = [w for w in s["warnings"] if f"--kind asset_id {ACCOUNT}" in w]
    assert len(hints) == 1


@pytest.mark.parametrize(
    "name", ["1; touch x", "$(id)", "a b", "x\n rtic scope approve", "z" * 300]
)
def test_an_account_name_from_a_file_is_never_offered_as_a_command(
    tmp_path: Path, name: str
) -> None:
    c, eid = workspace("aws:999999999999")

    def rename(d: list[dict[str, Any]]) -> None:
        for r in d:
            r["cloud"]["account"]["uid"] = name

    s = load(c, eid, tmp_path, rename)
    assert s["accepted"] == 0
    assert not [w for w in s["warnings"] if "add-rule" in w or name in w]


@pytest.mark.parametrize(
    ("service", "kind", "area"),
    [
        ("s3", "AwsS3Bucket", "storage"),
        ("rds", "AwsRdsDbInstance", "database"),
        ("ec2", "AwsEc2SecurityGroup", "network"),
        ("ec2", "AwsEc2Instance", "compute"),
        ("networking", "FirewallRule", "network"),
        ("keyvault", "KeyVault", "keys"),
        ("iam", "AwsIamUser", "account"),
        ("somethingnew", "X", "account"),
    ],
)
def test_areas(service: str, kind: str, area: str) -> None:
    assert area_of(service, kind) == area


def test_a_kubernetes_cluster_is_not_planned_like_a_cloud_account(tmp_path: Path) -> None:
    c, eid = workspace("kubernetes:synthetic-cluster")

    def edit(d: list[dict[str, Any]]) -> None:
        del d[1:]
        del d[0]["cloud"]
        d[0]["unmapped"].update(provider="kubernetes", provider_uid="synthetic-cluster")

    assert load(c, eid, tmp_path, edit)["accepted"] == 1
    assert set(entities(c, eid)) == {"cluster"}
    obl.install_builtin(c, "cloud")
    assert obl.generate_plan(c, eid, "cloud")["created"] == 0


def test_rows_without_an_account_and_other_products_are_refused(tmp_path: Path) -> None:
    c, eid = workspace()

    def no_account(d: list[dict[str, Any]]) -> None:
        del d[0]["cloud"]
        del d[0]["unmapped"]["provider_uid"]

    s = load(c, eid, tmp_path, no_account)
    assert s["rejected"] == 1 and s["accepted"] == 8
    for edit, message in (
        (lambda d: [r["metadata"]["product"].update(name="Other") for r in d], "Prowler"),
        (lambda d: [r.update(class_uid=2001) for r in d], "Prowler 3"),
    ):
        with pytest.raises(ValidationFailed, match=message):
            load(c, eid, tmp_path, edit)


def test_an_unfinished_file_is_read_and_said() -> None:
    text = FIX.read_text().rstrip().removesuffix("]").rstrip() + ","
    a = ProwlerAdapter()
    assert len(list(a.parse(text.encode()))) == 9
    assert any("not finished" in n for n in a.notes)


def test_the_watch_folder_recognizes_prowler() -> None:
    head = FIX.read_bytes()[:4096]
    assert detect_format(Path("prowler-output-1.ocsf.json"), head) == "prowler"
    assert detect_format(Path("x.json"), head) == "prowler"
    assert detect_format(Path("x.ocsf.json"), b'[{"class_uid": 2004}]') != "prowler"
