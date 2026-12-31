"""Prowler adapter: OCSF Detection Findings (``prowler ... -M json-ocsf``), Prowler 4.6 and later.

- **Verdict:** it is in ``status_code``. ``status`` only says whether a finding is new or muted, and
  a muted failure is still a failure.
- **Never read:** ``resources[].data`` (the raw configuration, which can hold passwords), labels,
  tags, e-mail addresses and notes.
- **Account:** ``provider:account``, for example ``aws:111122223333``. Scope decides on it with a
  rule of kind ``asset_id``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from rtic.ingestion.base import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    NO_ROWS,
    AdapterError,
    AdapterInfo,
    CloudCheck,
    RejectedRow,
    canonical_sha256,
    first_text,
    whole_number,
)

INFO = AdapterInfo(
    name="prowler",
    version="1",
    formats=("Prowler OCSF JSON (-M json-ocsf)",),
    supported_versions="OCSF class 2004 as written by Prowler 4.6 to 5.55",
    provenance_fields=("metadata.event_code", "cloud.account.uid", "resources[0].uid", "time"),
    redaction="resource configuration, labels, tags and notes are never read; messages are "
    "redacted per policy",
    limits=f"max {DEFAULT_MAX_BYTES // (1024 * 1024)} MiB file, {DEFAULT_MAX_ENTRIES} rows",
    limitations=(
        "a failed check is a scanner result, not a finding; a passed check is evidence, not a "
        "conclusion",
        "resources are not listed in the inventory; each account becomes one subject per area",
        "Prowler 3 output (OCSF class 2001) and Prowler's CSV are not supported",
    ),
)

_SEVERITY = {1: "informational", 2: "low", 3: "medium", 4: "high", 5: "critical"}
_VERDICT = {"PASS": "pass", "FAIL": "fail", "MANUAL": "manual"}
_NOT_ACCOUNTS = frozenset({"iac", "llm", "image"})

# Prowler's service names for AWS, Azure and Google Cloud. A service that is not listed is
# recorded for the account as a whole.
_AREAS = {
    "storage": "s3 s3control glacier efs fsx backup storage cloudstorage dlm storagegateway",
    "database": "rds dynamodb redshift docdb neptune elasticache memorydb opensearch athena "
    "sqlserver mysql postgresql cosmosdb databricks cloudsql bigquery",
    "network": "vpc elb elbv2 cloudfront route53 networkfirewall wafv2 waf globalaccelerator "
    "directconnect network networking dns apigateway apigatewayv2",
    "compute": "ec2 awslambda ecs eks ecr autoscaling lightsail sagemaker vm app aks "
    "containerregistry compute gke gcr cloudrun dataproc artifacts",
    "keys": "kms secretsmanager acm acmpca keyvault secretmanager",
}
_AREA_OF = {service: area for area, names in _AREAS.items() for service in names.split()}
_NETWORK_TYPES = ("securitygroup", "firewall", "networkacl", "vpc", "subnet", "network", "address")


def area_of(service: str, resource_type: str) -> str:
    area = _AREA_OF.get(service.lower(), "account")
    kind = resource_type.lower().replace("-", "").replace("_", "")
    if area == "compute" and any(word in kind for word in _NETWORK_TYPES):
        return "network"
    return area


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first(value: Any) -> dict[str, Any]:
    return _obj(value[0]) if isinstance(value, list) and value else {}


def _compliance(value: Any) -> tuple[str, ...]:
    out = []
    for framework, ids in list(_obj(value).items())[:40]:
        if isinstance(ids, list):
            out.append(f"{str(framework)[:80]}: {', '.join(str(i) for i in ids[:20])[:200]}")
    return tuple(out)


class ProwlerAdapter:
    info = INFO

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self.max_entries = max_entries
        self.notes: list[str] = []

    def parse(self, data: bytes) -> Iterator[RejectedRow | CloudCheck]:
        self.notes = []
        rows = self._rows(data)
        if not rows:
            raise AdapterError(NO_ROWS)
        if len(rows) > self.max_entries:
            raise AdapterError(f"file has more than {self.max_entries} rows")
        ours = [r for r in rows if isinstance(r, dict) and self._product(r) == "prowler"]
        if not ours:
            raise AdapterError("not a Prowler OCSF file")
        if all(r.get("class_uid") == 2001 for r in ours):
            raise AdapterError(
                "written by Prowler 3 (OCSF class 2001); scan again with Prowler 4.6 or later"
            )
        muted = manual = 0
        for index, row in enumerate(rows):
            got = self._check(index, row)
            if isinstance(got, CloudCheck):
                muted += got.muted and got.verdict == "fail"
                manual += got.verdict == "manual"
            yield got
        if muted:
            self.notes.append(
                f"{muted} failed check(s) were muted in Prowler; they are imported as failed"
            )
        if manual:
            self.notes.append(f"{manual} check(s) need a person: Prowler could not decide them")

    def _rows(self, data: bytes) -> list[Any]:
        try:
            text = data.decode("utf-8-sig").strip()
        except UnicodeDecodeError as exc:
            raise AdapterError("file is not UTF-8 text") from exc
        if not text:
            return []
        try:
            doc = json.loads(text)
        except RecursionError as exc:
            raise AdapterError("file is nested too deeply") from exc
        except json.JSONDecodeError:
            # Prowler writes "[", then each finding with a comma, and "]" at the very end.
            try:
                doc = json.loads(text.rstrip().removesuffix(",") + "]")
            except (json.JSONDecodeError, RecursionError) as exc:
                raise AdapterError("file is not valid JSON") from exc
            self.notes.append("the file was not finished; the scan may have been interrupted")
        if not isinstance(doc, list):
            raise AdapterError("not a Prowler OCSF file (a JSON list)")
        return doc

    @staticmethod
    def _product(row: dict[str, Any]) -> str:
        return first_text(_obj(_obj(row.get("metadata")).get("product")), "name").lower()

    def _check(self, index: int, row: Any) -> RejectedRow | CloudCheck:
        if not isinstance(row, dict) or self._product(row) != "prowler":
            return RejectedRow(index, "not a Prowler finding")
        if row.get("class_uid") != 2004:
            return RejectedRow(index, "not an OCSF Detection Finding (class 2004)")
        info = _obj(row.get("finding_info"))
        check = first_text(_obj(row.get("metadata")), "event_code") or first_text(
            _obj(info.get("analytic")), "uid"
        )
        if not check:
            return RejectedRow(index, "no check ID (Prowler before 4.6)")
        verdict = _VERDICT.get(first_text(row, "status_code").upper())
        if verdict is None:
            return RejectedRow(index, "no verdict (status_code)")
        cloud, more = _obj(row.get("cloud")), _obj(row.get("unmapped"))
        provider = (first_text(more, "provider") or first_text(cloud, "provider")).lower()
        account = first_text(_obj(cloud.get("account")), "uid") or first_text(more, "provider_uid")
        if not provider or not account or provider in _NOT_ACCOUNTS:
            return RejectedRow(index, "no cloud account to check against the scope")
        res = _first(row.get("resources"))
        resource = first_text(res, "uid") or first_text(res, "name") or account
        region = (
            first_text(res, "region") or first_text(cloud, "region") or first_text(res, "namespace")
        )
        service, kind = first_text(_obj(res.get("group")), "name"), first_text(res, "type")
        identity = json.dumps([check, provider, account, region, resource])
        seconds = whole_number(row.get("time"), 1, 32_503_680_000)
        sha, size = canonical_sha256(row)
        return CloudCheck(
            index=index,
            # The same check on the same resource has the same key in every scan.
            source_key=f"prowler:{hashlib.sha256(identity.encode()).hexdigest()[:40]}",
            original_sha256=sha,
            original_size=size,
            tool="prowler",
            provider=provider[:60],
            account=account[:500],
            region=region[:100],
            area="cluster" if provider == "kubernetes" else area_of(service, kind),
            service=service[:100],
            resource=resource[:2000],
            resource_type=kind[:200],
            check_id=check[:300],
            title=(first_text(info, "title") or check)[:300],
            verdict=verdict,
            muted=row.get("status_id") == 3,
            severity=_SEVERITY.get(whole_number(row.get("severity_id"), 1, 5) or 0),
            message=(first_text(row, "message") or first_text(row, "status_detail"))[:4000],
            risk=first_text(row, "risk_details")[:4000],
            remediation=first_text(_obj(row.get("remediation")), "desc")[:4000],
            compliance=_compliance(more.get("compliance")),
            observed_at=(
                datetime.fromtimestamp(seconds, UTC).isoformat().replace("+00:00", "Z")
                if seconds
                else None
            ),
        )
