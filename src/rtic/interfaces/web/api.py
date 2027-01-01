"""Workbench JSON API: a thin map from routes to application services (ADR-0012).

Every handler receives a per-request ``ServiceContext`` for the launching human actor. Permission
checks, validation of domain values, transactions and audit happen in ``rtic.application``. Request
bodies are parsed with ``extra="forbid"`` models so unknown fields are rejected, not ignored.
"""

from __future__ import annotations

import base64
import os
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticError

from rtic import __version__
from rtic.application import (
    audit,
    briefing,
    checklists,
    coverage_map,
    engagements,
    history,
    imports,
    inventory,
    obligations,
    proposals,
    reports,
    retests,
    scanner_results,
    scope,
    surface_map,
    tasks,
    views,
    workspace,
)
from rtic.application import portability as port
from rtic.domain import cvss
from rtic.errors import ValidationFailed
from rtic.ingestion import har
from rtic.ingestion import inventory as inv_adapter
from rtic.interfaces.web.server import Download, Request, Router
from rtic.storage import migrate

router = Router()
MAX_UPLOAD_BYTES = 48 * 1024 * 1024  # base64 inflates by 4/3; the JSON body cap is raised for this


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def body[M: BaseModel](req: Request, model: type[M]) -> M:
    try:
        return model.model_validate(req.body)
    except PydanticError as exc:
        errors = [
            {"field": ".".join(str(p) for p in e["loc"]), "problem": e["msg"]}
            for e in exc.errors()[:20]
        ]
        raise ValidationFailed("invalid request body", errors=errors) from exc


# ------------------------------------------------------------------ session and workspace


@router.get("/session")
def session(req: Request) -> dict[str, Any]:
    c = req.ctx
    return {
        "actor": c.actor.label,
        "workspace": c.paths.name,
        "rtic_version": __version__,
        "schema_version": migrate.current_version(c.conn),
    }


@router.get("/actors")
def actors(req: Request) -> dict[str, str]:
    rows = req.ctx.conn.execute("SELECT id, kind, name FROM actor ORDER BY id").fetchall()
    return {r["id"]: f"{r['kind']}:{r['name']}" for r in rows}


@router.get("/health")
def health(req: Request) -> dict[str, Any]:
    return workspace.doctor(req.ctx.paths)


@router.get("/adapters")
def adapters(req: Request) -> list[dict[str, Any]]:
    infos: list[dict[str, Any]] = [har.INFO.as_dict(), inv_adapter.INFO.as_dict()]
    for module, extra in (
        ("openapi", "openapi"),
        ("burp", "burp"),
        ("nmap", "burp"),
        ("nessus", "burp"),
        ("sharphound", ""),
        ("nuclei", ""),
        ("ffuf", ""),
        ("httpx", ""),
        ("subfinder", ""),
        ("prowler", ""),
    ):
        try:
            mod = __import__(f"rtic.ingestion.{module}", fromlist=["INFO"])
            infos.append({**mod.INFO.as_dict(), "available": True})
        except ImportError:
            infos.append({"name": module, "available": False, "install": f"rtic[{extra}]"})
    for info in infos:
        info.setdefault("available", True)
    return infos


@router.get("/packs")
def packs(req: Request) -> list[dict[str, Any]]:
    return obligations.list_packs(req.ctx)


@router.get("/cvss")
def cvss_score(req: Request) -> dict[str, Any]:
    """Score one vector, or list the base metrics for the calculator when none is given."""
    vector = req.q("vector")
    if not vector:
        return {"metrics": cvss.calculator()}
    try:
        return cvss.parse(vector).as_dict()
    except ValueError as exc:  # an unfinished vector is normal while someone is typing
        return {"problem": str(exc)}


@router.get("/engagements")
def engagement_list(req: Request) -> list[Any]:
    return [e.model_dump(mode="json") for e in engagements.list_engagements(req.ctx)]


# ------------------------------------------------------------------ overview and history


@router.get("/e/{eid}")
def engagement(req: Request) -> Any:
    return engagements.get_engagement(req.ctx, req.params["eid"])


@router.get("/e/{eid}/brief")
def brief(req: Request) -> dict[str, Any]:
    return briefing.engagement_brief(req.ctx, req.params["eid"])


@router.get("/e/{eid}/coverage")
def coverage(req: Request) -> dict[str, Any]:
    return obligations.coverage(
        req.ctx, req.params["eid"], pack=req.q("pack"), context=req.q("context")
    )


@router.get("/e/{eid}/coverage-map")
def coverage_by_control(req: Request) -> dict[str, Any]:
    return coverage_map.coverage_map(
        req.ctx, req.params["eid"], pack=req.q("pack"), context=req.q("context")
    )


@router.get("/e/{eid}/checklist")
def framework_checklist(req: Request) -> dict[str, Any]:
    return checklists.checklist(req.ctx, req.params["eid"], req.q("name") or "wstg")


@router.get("/e/{eid}/coverage-trend")
def coverage_trend(req: Request) -> dict[str, Any]:
    return coverage_map.coverage_trend(
        req.ctx, req.params["eid"], pack=req.q("pack"), context=req.q("context")
    )


@router.get("/e/{eid}/timeline")
def timeline(req: Request) -> dict[str, Any]:
    return briefing.history(
        req.ctx,
        req.params["eid"],
        subject_id=req.q("subject"),
        after_seq=req.qint("after_seq", 0, lo=0, hi=2**62),
        limit=req.qint("limit", 50, hi=200),
    )


@router.get("/e/{eid}/pulse")
def engagement_pulse(req: Request) -> dict[str, object]:
    return audit.pulse(req.ctx, req.params["eid"])


@router.get("/e/{eid}/imports")
def import_list(req: Request) -> list[dict[str, Any]]:
    return imports.list_batches(req.ctx, req.params["eid"], limit=req.qint("limit", 50, hi=200))


@router.get("/e/{eid}/diff")
def diff(req: Request) -> dict[str, Any]:
    return history.import_diff(
        req.ctx, req.params["eid"], req.q("batch"), limit=req.qint("limit", 50, hi=200)
    )


# ------------------------------------------------------------------ inventory


@router.get("/e/{eid}/operations")
def operations(req: Request) -> dict[str, Any]:
    return inventory.list_operations(
        req.ctx,
        req.params["eid"],
        host=req.q("host"),
        method=req.q("method"),
        decision=req.q("decision"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/interfaces")
def interfaces(req: Request) -> dict[str, Any]:
    return inventory.list_interfaces(
        req.ctx,
        req.params["eid"],
        kind=req.q("kind"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/entities")
def entities(req: Request) -> dict[str, Any]:
    return inventory.list_entities(
        req.ctx,
        req.params["eid"],
        kind=req.q("kind"),
        object_type=req.q("type"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/assets")
def assets(req: Request) -> dict[str, Any]:
    return inventory.list_assets(
        req.ctx, req.params["eid"], after=req.q("after"), limit=req.qint("limit", 100, hi=200)
    )


@router.get("/e/{eid}/evidence")
def evidence(req: Request) -> dict[str, Any]:
    return inventory.list_evidence(
        req.ctx,
        req.params["eid"],
        kind=req.q("kind"),
        batch=req.q("batch"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/records/{rid}")
def record(req: Request) -> dict[str, Any]:
    return inventory.get_record(req.ctx, req.params["eid"], req.params["rid"])


def _ids(text: str | None) -> list[str]:
    return [x for x in (text or "").split(",") if x]


@router.get("/e/{eid}/map")
def surface(req: Request) -> dict[str, Any]:
    return surface_map.surface_map(
        req.ctx,
        req.params["eid"],
        root=req.q("root"),
        opened=_ids(req.q("open")),
        closed=_ids(req.q("shut")),
        show=_ids(req.q("show")),
    )


@router.get("/e/{eid}/find")
def find(req: Request) -> dict[str, Any]:
    return surface_map.find(req.ctx, req.params["eid"], req.q("q") or "")


@router.get("/e/{eid}/versions/{sid}")
def versions(req: Request) -> dict[str, Any]:
    return history.list_versions(req.ctx, req.params["eid"], req.params["sid"])


@router.get("/e/{eid}/search")
def search(req: Request) -> dict[str, Any]:
    q = req.q("q")
    if not q:
        raise ValidationFailed("query parameter 'q' is required")
    return inventory.search(req.ctx, req.params["eid"], q, limit=req.qint("limit", 20, hi=50))


# ------------------------------------------------------------------ obligations


@router.get("/e/{eid}/obligations")
def obligation_list(req: Request) -> dict[str, Any]:
    filters = {k: v for k in ("applicability", "execution", "outcome", "review") if (v := req.q(k))}
    return obligations.list_obligations(
        req.ctx,
        req.params["eid"],
        filters=filters,
        coverage_set=req.q("set"),
        state=req.q("state"),
        asset_id=req.q("asset"),
        control_id=req.q("control"),
        subject_id=req.q("subject"),
        freshness=req.q("freshness"),
        sort=req.q("sort"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/views")
def view_list(req: Request) -> list[dict[str, Any]]:
    return views.list_views(req.ctx, req.params["eid"], req.q("page") or "")


class ViewBody(_In):
    page: Literal["matrix", "results"]
    name: str = Field(max_length=200)
    query: dict[str, str] = Field(max_length=12)


@router.post("/views")
def view_save(req: Request) -> dict[str, Any]:
    b = body(req, ViewBody)
    return views.save_view(req.ctx, b.page, b.name, b.query)


@router.post("/views/{vid}/delete")
def view_delete(req: Request) -> dict[str, Any]:
    views.delete_view(req.ctx, req.params["vid"])
    return {"deleted": req.params["vid"]}


class PreviewBody(_In):
    ids: list[str] = Field(min_length=1, max_length=obligations.MAX_REVIEW)


@router.post("/e/{eid}/review-preview")
def review_preview(req: Request) -> list[dict[str, Any]]:
    return obligations.review_preview(req.ctx, req.params["eid"], body(req, PreviewBody).ids)


@router.get("/e/{eid}/obligations/{oid}")
def obligation(req: Request) -> dict[str, Any]:
    return obligations.get_obligation(req.ctx, req.params["eid"], req.params["oid"])


class AttemptBody(_In):
    outcome: str
    summary: str = Field(min_length=1, max_length=10_000)
    conditions: str = Field(default="", max_length=10_000)
    limitations: str = Field(default="", max_length=10_000)
    not_tried: str = Field(default="", max_length=10_000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    evidence: list[obligations.EvidenceUse] = Field(default_factory=list, max_length=100)
    retest: bool = False
    expected_row_version: int


@router.post("/e/{eid}/obligations/{oid}/attempt")
def attempt(req: Request) -> dict[str, Any]:
    b = body(req, AttemptBody)
    a = obligations.AttemptInput.model_validate(b.model_dump(exclude={"expected_row_version"}))
    return obligations.record_attempt(
        req.ctx, req.params["eid"], req.params["oid"], a, b.expected_row_version
    )


class ExecutionBody(_In):
    value: str
    reason: str = Field(default="", max_length=2000)
    blocker: str = Field(default="", max_length=2000)
    next_review_at: str | None = None
    expected_row_version: int


@router.post("/e/{eid}/obligations/{oid}/execution")
def execution(req: Request) -> dict[str, Any]:
    b = body(req, ExecutionBody)
    return obligations.set_execution(
        req.ctx,
        req.params["eid"],
        req.params["oid"],
        b.value,
        b.expected_row_version,
        reason=b.reason,
        blocker=b.blocker,
        next_review_at=b.next_review_at,
    )


class ValueBody(_In):
    value: str
    reason: str = Field(default="", max_length=2000)
    expected_row_version: int


@router.post("/e/{eid}/obligations/{oid}/applicability")
def applicability(req: Request) -> dict[str, Any]:
    b = body(req, ValueBody)
    return obligations.set_applicability(
        req.ctx, req.params["eid"], req.params["oid"], b.value, b.reason, b.expected_row_version
    )


@router.post("/e/{eid}/obligations/{oid}/review")
def review(req: Request) -> dict[str, Any]:
    b = body(req, ValueBody)
    return obligations.review_obligation(
        req.ctx, req.params["eid"], req.params["oid"], b.value, b.reason, b.expected_row_version
    )


class VersionBody(_In):
    expected_row_version: int


@router.post("/e/{eid}/attempts/{aid}/accept")
def accept_attempt(req: Request) -> dict[str, Any]:
    b = body(req, VersionBody)
    return obligations.accept_attempt_proposal(
        req.ctx, req.params["eid"], req.params["aid"], b.expected_row_version
    )


class PackBody(_In):
    name: str = Field(min_length=1, max_length=64)


@router.get("/packs/builtin")
def builtin_packs(req: Request) -> list[dict[str, Any]]:
    return obligations.list_builtin(req.ctx)


@router.post("/packs")
def install_pack(req: Request) -> dict[str, Any]:
    return obligations.install_builtin(req.ctx, body(req, PackBody).name)


@router.get("/e/{eid}/contexts")
def contexts(req: Request) -> list[dict[str, Any]]:
    return obligations.list_contexts(req.ctx, req.params["eid"])


class PlanBody(_In):
    pack: str = Field(min_length=1, max_length=200)
    dry_run: bool = True


@router.post("/e/{eid}/plan")
def plan(req: Request) -> dict[str, Any]:
    b = body(req, PlanBody)
    return obligations.generate_plan(req.ctx, req.params["eid"], b.pack, dry_run=b.dry_run)


# ------------------------------------------------------------------ findings


@router.get("/e/{eid}/findings")
def finding_list(req: Request) -> list[dict[str, Any]]:
    return obligations.list_findings(req.ctx, req.params["eid"])


@router.get("/e/{eid}/findings/{fid}")
def finding(req: Request) -> dict[str, Any]:
    return retests.get_finding(req.ctx, req.params["eid"], req.params["fid"])


@router.get("/e/{eid}/retests")
def retest_list(req: Request) -> dict[str, Any]:
    return retests.list_retests(req.ctx, req.params["eid"])


@router.post("/e/{eid}/findings/{fid}/risk")
def risk_accept(req: Request) -> dict[str, Any]:
    cmd = body(req, retests.RiskInput)
    return retests.accept_risk(req.ctx, req.params["eid"], req.params["fid"], cmd)


class EndRiskBody(_In):
    note: str = Field(max_length=5000)


@router.post("/e/{eid}/findings/{fid}/risk/end")
def risk_end(req: Request) -> dict[str, Any]:
    note = body(req, EndRiskBody).note
    return retests.end_risk(req.ctx, req.params["eid"], req.params["fid"], note)


@router.post("/e/{eid}/findings")
def finding_create(req: Request) -> dict[str, Any]:
    return obligations.create_finding(
        req.ctx, req.params["eid"], body(req, obligations.FindingInput)
    )


class FindingUpdateBody(_In):
    changes: obligations.FindingUpdate
    expected_row_version: int


@router.post("/e/{eid}/findings/{fid}")
def finding_update(req: Request) -> dict[str, Any]:
    b = body(req, FindingUpdateBody)
    return obligations.update_finding(
        req.ctx, req.params["eid"], req.params["fid"], b.changes, b.expected_row_version
    )


class DecisionBody(_In):
    decision: str
    note: str = Field(default="", max_length=10_000)
    expected_row_version: int


@router.post("/e/{eid}/findings/{fid}/review")
def finding_review(req: Request) -> dict[str, Any]:
    b = body(req, DecisionBody)
    return obligations.review_finding(
        req.ctx, req.params["eid"], req.params["fid"], b.decision, b.note, b.expected_row_version
    )


# ------------------------------------------------------------------ scanner results


@router.get("/e/{eid}/scanner-results")
def scanner_result_list(req: Request) -> dict[str, Any]:
    latest = req.q("latest")
    return scanner_results.list_results(
        req.ctx,
        req.params["eid"],
        status=req.q("status"),
        severity=req.q("severity"),
        tool=req.q("tool"),
        latest=None if latest is None else latest == "yes",
        again=req.q("again") == "yes",
        sort=req.q("sort"),
        after=req.q("after"),
        limit=req.qint("limit", 50, hi=200),
    )


@router.get("/e/{eid}/scanner-results/{rid}")
def scanner_result(req: Request) -> dict[str, Any]:
    return scanner_results.get_result(req.ctx, req.params["eid"], req.params["rid"])


class TriageBody(_In):
    action: Literal["dismiss", "reopen", "promote"]
    ids: list[str] = Field(min_length=1, max_length=scanner_results.MAX_BATCH)
    reason: str = Field(default="", max_length=2000)


@router.post("/e/{eid}/scanner-results")
def scanner_result_triage(req: Request) -> dict[str, Any]:
    b = body(req, TriageBody)
    eid = req.params["eid"]
    if b.action == "dismiss":
        return scanner_results.dismiss(req.ctx, eid, b.ids, b.reason)
    if b.action == "reopen":
        return scanner_results.reopen(req.ctx, eid, b.ids)
    return scanner_results.promote(req.ctx, eid, b.ids)


# ------------------------------------------------------------------ changes, proposals, tasks


@router.get("/e/{eid}/changes")
def change_list(req: Request) -> dict[str, Any]:
    return history.list_changes(
        req.ctx,
        req.params["eid"],
        status=req.q("status"),
        obligation_id=req.q("obligation"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/changes/{cid}")
def change(req: Request) -> dict[str, Any]:
    return history.get_change(req.ctx, req.params["eid"], req.params["cid"])


@router.post("/e/{eid}/changes/{cid}/decide")
def change_decide(req: Request) -> dict[str, Any]:
    b = body(req, DecisionBody)
    return history.decide_change(
        req.ctx, req.params["eid"], req.params["cid"], b.decision, b.note, b.expected_row_version
    )


@router.get("/e/{eid}/proposals")
def proposal_list(req: Request) -> list[dict[str, Any]]:
    status = req.q("status", "open")
    return proposals.list_proposals(
        req.ctx, req.params["eid"], status=None if status == "all" else status, kind=req.q("kind")
    )


class ProposalDecision(_In):
    accept: bool
    note: str = Field(default="", max_length=10_000)


@router.post("/e/{eid}/proposals/{pid}/decide")
def proposal_decide(req: Request) -> dict[str, Any]:
    b = body(req, ProposalDecision)
    return proposals.decide_proposal(
        req.ctx, req.params["eid"], req.params["pid"], b.accept, b.note
    )


@router.get("/e/{eid}/tasks")
def task_list(req: Request) -> dict[str, Any]:
    return tasks.list_tasks(
        req.ctx,
        req.params["eid"],
        status=req.q("status"),
        kind=req.q("kind"),
        after=req.q("after"),
        limit=req.qint("limit", 100, hi=200),
    )


@router.get("/e/{eid}/tasks/{tid}")
def task(req: Request) -> dict[str, Any]:
    return tasks.get_task(req.ctx, req.params["eid"], req.params["tid"])


class ClaimBody(_In):
    lease_seconds: int = Field(default=900, ge=60, le=7200)


@router.post("/e/{eid}/tasks/{tid}/claim")
def task_claim(req: Request) -> dict[str, Any]:
    b = body(req, ClaimBody)
    return tasks.claim(req.ctx, req.params["eid"], req.params["tid"], b.lease_seconds)


class NoteBody(_In):
    note: str = Field(default="", max_length=10_000)


@router.post("/e/{eid}/tasks/{tid}/release")
def task_release(req: Request) -> dict[str, Any]:
    return tasks.release(req.ctx, req.params["eid"], req.params["tid"], body(req, NoteBody).note)


class CloseBody(_In):
    status: Literal["done", "cancelled"]
    note: str = Field(default="", max_length=10_000)


@router.post("/e/{eid}/tasks/{tid}/close")
def task_close(req: Request) -> dict[str, Any]:
    b = body(req, CloseBody)
    return tasks.close(req.ctx, req.params["eid"], req.params["tid"], b.status, b.note)


# ------------------------------------------------------------------ scope


@router.get("/e/{eid}/scope")
def scope_versions(req: Request) -> list[Any]:
    return [v.model_dump(mode="json") for v in scope.list_versions(req.ctx, req.params["eid"])]


@router.get("/e/{eid}/scope/{ref}")
def scope_version(req: Request) -> Any:
    ref = req.params["ref"]
    return scope.get_version(req.ctx, req.params["eid"], int(ref) if ref.isdigit() else ref)


@router.get("/e/{eid}/classify")
def classify(req: Request) -> Any:
    target = req.q("target")
    if not target:
        raise ValidationFailed("query parameter 'target' is required")
    return scope.classify(
        req.ctx, req.params["eid"], target, preview_draft=req.q("preview_draft") == "true"
    )


class DraftBody(_In):
    copy_active: bool = True


@router.post("/e/{eid}/scope/draft")
def scope_draft(req: Request) -> Any:
    return scope.create_draft(
        req.ctx, req.params["eid"], copy_active=body(req, DraftBody).copy_active
    )


class DraftFieldsBody(scope.DraftFields):
    expected_row_version: int


@router.post("/e/{eid}/scope/draft/fields")
def scope_fields(req: Request) -> Any:
    b = body(req, DraftFieldsBody)
    fields = scope.DraftFields.model_validate(b.model_dump(exclude={"expected_row_version"}))
    return scope.update_draft(req.ctx, req.params["eid"], fields, b.expected_row_version)


@router.post("/e/{eid}/scope/draft/rules")
def scope_add_rule(req: Request) -> Any:
    return scope.add_rule(req.ctx, req.params["eid"], body(req, scope.AddRule))


@router.post("/e/{eid}/scope/rules/{rid}/remove")
def scope_remove_rule(req: Request) -> dict[str, Any]:
    body(req, _In)
    scope.remove_rule(req.ctx, req.params["eid"], req.params["rid"])
    return {"removed": req.params["rid"]}


@router.post("/e/{eid}/scope/{svid}/approve")
def scope_approve(req: Request) -> Any:
    return scope.approve(
        req.ctx, req.params["eid"], req.params["svid"], body(req, VersionBody).expected_row_version
    )


@router.post("/e/{eid}/scope/draft/withdraw")
def scope_withdraw(req: Request) -> Any:
    body(req, _In)
    return scope.withdraw_draft(req.ctx, req.params["eid"])


# ------------------------------------------------------------------ import and export


class UploadBody(_In):
    adapter: imports.AdapterName
    filename: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1, max_length=(MAX_UPLOAD_BYTES * 4) // 3 + 4)
    dry_run: bool = True
    base_url: str | None = Field(default=None, max_length=2048)
    out_of_scope: Literal["quarantine", "drop"] = "quarantine"


@router.post("/e/{eid}/import", max_body=(MAX_UPLOAD_BYTES * 4) // 3 + 4096)
def import_upload(req: Request) -> dict[str, Any]:
    """The operator picked a local file in the browser; it is imported exactly like the CLI does."""
    b = body(req, UploadBody)
    try:
        data = base64.b64decode(b.content_base64, validate=True)
    except ValueError as exc:
        raise ValidationFailed("file content is not valid base64") from exc
    name = Path(b.filename).name or "upload"
    tmp_root = req.ctx.paths.root / "tmp"
    tmp_root.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=tmp_root) as tmp:
        path = Path(tmp) / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return imports.import_file(
            req.ctx,
            req.params["eid"],
            path,
            adapter=b.adapter,
            dry_run=b.dry_run,
            out_of_scope=b.out_of_scope,
            base_url=b.base_url or None,
        )


@router.post("/e/{eid}/report/{fmt}")
def report_download(req: Request) -> Download:
    """POST because a download is an audited export (EXPORT permission), not a plain read."""
    body(req, _In)
    fmt = req.params["fmt"]
    data, media, ext = reports.render_download(req.ctx, req.params["eid"], fmt)
    return Download(data, media, f"{req.params['eid']}-report.{ext}")


@router.get("/e/{eid}/report-checks")
def report_checks(req: Request) -> dict[str, Any]:
    return reports.report_checks(req.ctx, req.params["eid"])


@router.get("/e/{eid}/report-preview")
def report_preview(req: Request) -> dict[str, Any]:
    """The report's Markdown text, for an in-page preview (VIEW; nothing is written)."""
    data = reports.report_data(req.ctx, req.params["eid"])
    return {"markdown": reports.render_report(data, "markdown")}


@router.post("/e/{eid}/export")
def export_download(req: Request) -> Download:
    body(req, _In)
    eid = req.params["eid"]
    tmp_root = req.ctx.paths.root / "tmp"
    tmp_root.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=tmp_root) as tmp:
        path = Path(tmp) / f"{eid}.rticx"
        port.export_engagement(req.ctx, eid, path)
        return Download(path.read_bytes(), "application/zip", f"{eid}.rticx")
