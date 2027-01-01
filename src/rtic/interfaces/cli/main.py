"""``rtic`` command-line interface. A thin transport: parse, call one service, render."""

from __future__ import annotations

import getpass
import json
import os
import re
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError

from rtic import __version__
from rtic.errors import RticError
from rtic.interfaces.cli import output as out

app = typer.Typer(
    name="rtic",
    help="RTIC: local-first system of record for authorized security assessments. "
    "Performs no actions against targets.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
program_app = typer.Typer(
    help="Programs (long-lived client or research contexts).", no_args_is_help=True
)
engagement_app = typer.Typer(
    help="Engagements (time-bounded, authorized assessments).", no_args_is_help=True
)
scope_app = typer.Typer(
    help="Versioned scope: draft, rules, approval, classification.", no_args_is_help=True
)
app.add_typer(program_app, name="program")
app.add_typer(engagement_app, name="engagement")
app.add_typer(scope_app, name="scope")
import_app = typer.Typer(
    help="Import operator-selected local files (never fetches URLs).", no_args_is_help=True
)
inventory_app = typer.Typer(
    help="Observed inventory, evidence and provenance.", no_args_is_help=True
)
app.add_typer(import_app, name="import")
app.add_typer(inventory_app, name="inventory")
pack_app = typer.Typer(
    help="Data-only control packs (versioned, immutable once installed).", no_args_is_help=True
)
context_app = typer.Typer(
    help="Assessment contexts (role labels and assumptions; no secrets).", no_args_is_help=True
)
obligation_app = typer.Typer(
    help="Assessment obligations: plan, lifecycle, attempts, review.", no_args_is_help=True
)
result_app = typer.Typer(no_args_is_help=True, help="Scanner results: list and triage.")
finding_app = typer.Typer(
    help="Findings: drafts, evidence links, human review.", no_args_is_help=True
)
app.add_typer(pack_app, name="pack")
app.add_typer(context_app, name="context")
app.add_typer(obligation_app, name="obligation")
app.add_typer(finding_app, name="finding")
app.add_typer(result_app, name="result")
mcp_app = typer.Typer(help="MCP server for AI clients (stdio).", no_args_is_help=True)
proposal_app = typer.Typer(
    help="Draft contributions (e.g. from AI clients) awaiting a human.", no_args_is_help=True
)
app.add_typer(mcp_app, name="mcp")
app.add_typer(proposal_app, name="proposal")
change_app = typer.Typer(
    help="Change records: why conclusions became stale; human triage.", no_args_is_help=True
)
task_app = typer.Typer(
    help="Review/documentation tasks with bounded claim leases.", no_args_is_help=True
)
app.add_typer(change_app, name="change")
app.add_typer(task_app, name="task")

EXIT_CODES = {
    "validation_failed": 2,
    "not_found": 3,
    "permission_denied": 4,
    "conflict": 5,
    "invalid_transition": 5,
    "workspace_error": 6,
    "migration_error": 6,
}


@dataclass
class Options:
    workspace: str | None
    actor: str
    as_json: bool


def _default_actor() -> str:
    env = os.environ.get("RTIC_ACTOR")
    if env:
        return env
    try:
        user = getpass.getuser()
    except (KeyError, OSError):  # pragma: no cover
        user = "operator"
    user = re.sub(r"[^A-Za-z0-9._@-]", "_", user)[:64] or "operator"
    return f"human:{user}"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"rtic {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    workspace: Annotated[
        str | None,
        typer.Option(
            "--workspace",
            "-w",
            envvar="RTIC_WORKSPACE",
            help="Workspace name (default: 'default').",
        ),
    ] = None,
    actor: Annotated[
        str | None,
        typer.Option(
            "--actor",
            help="Acting identity, 'human:<name>' or 'agent:<client>'. Local trusted "
            "configuration, not authentication. Default: $RTIC_ACTOR or human:<os user>.",
        ),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable JSON output.")] = False,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    ctx.obj = Options(workspace=workspace, actor=actor or _default_actor(), as_json=as_json)


def _opts(ctx: typer.Context) -> Options:
    obj = ctx.find_root().obj
    assert isinstance(obj, Options)
    return obj


def _fail(opts: Options, err: dict[str, Any], code: int) -> None:
    if opts.as_json:
        out.emit_json({"ok": False, "error": err})
    else:
        msg = f"error [{err['code']}]: {err['message']}"
        details = err.get("details")
        if details:
            msg += "\n" + "\n".join(f"  {k}: {v}" for k, v in details.items())
        typer.echo(msg, err=True)
    raise typer.Exit(code)


@contextmanager
def _errors(opts: Options) -> Iterator[None]:
    try:
        yield
    except RticError as exc:
        _fail(opts, exc.to_dict(), EXIT_CODES.get(exc.code, 1))
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(p) for p in e['loc']) or 'input'}: {e['msg']}" for e in exc.errors()
        ]
        _fail(
            opts,
            {
                "code": "validation_failed",
                "message": "invalid input",
                "details": {"problems": problems},
            },
            2,
        )


def _run[T](ctx: typer.Context, fn: Callable[[Any], T], render: Callable[[T], str]) -> None:
    """Open the workspace as the configured actor, call ``fn(service_ctx)``, render it."""
    from rtic.application.context import open_context
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    with _errors(opts):
        sctx = open_context(workspace_paths(opts.workspace), opts.actor)
        try:
            result = fn(sctx)
        finally:
            sctx.close()
        if opts.as_json:
            out.emit_json({"ok": True, "result": result})
        else:
            typer.echo(render(result))


# ----------------------------------------------------------------------------- workspace


@app.command()
def init(
    ctx: typer.Context,
    name: Annotated[str | None, typer.Option(help="Display name for the workspace.")] = None,
) -> None:
    """Create (or verify) a local workspace and apply database migrations."""
    from rtic.application.workspace import init_workspace
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    with _errors(opts):
        paths = workspace_paths(opts.workspace)
        ws, created = init_workspace(paths, name)
        result = {"workspace": ws, "created": created, "path": str(paths.root)}
        if opts.as_json:
            out.emit_json({"ok": True, "result": result})
        else:
            verb = "created" if created else "already initialized"
            typer.echo(f"workspace '{paths.name}' {verb}: {paths.root}\nid: {ws.id}")


@app.command()
def migrate(ctx: typer.Context) -> None:
    """Apply pending database migrations to the workspace."""
    from rtic.application.workspace import migrate_workspace
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    with _errors(opts):
        applied = migrate_workspace(workspace_paths(opts.workspace))
        if opts.as_json:
            out.emit_json({"ok": True, "result": {"applied": applied}})
        else:
            typer.echo(f"applied migrations: {applied}" if applied else "schema up to date")


@app.command()
def doctor(ctx: typer.Context) -> None:
    """Check the local setup. Reports settings and counts only, never record contents."""
    from rtic.application.workspace import doctor as run_doctor
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    with _errors(opts):
        report = run_doctor(workspace_paths(opts.workspace))
        if opts.as_json:
            out.emit_json({"ok": report["ok"], "result": report})
        else:
            typer.echo(
                f"rtic {report['rtic_version']}  workspace '{report['workspace']}'"
                f"  {report['workspace_path']}"
            )
            typer.echo(
                out.table(
                    ["check", "status", "detail"],
                    [
                        [c["check"], "ok" if c["ok"] else "FAIL", c["detail"]]
                        for c in report["checks"]
                    ],
                )
            )
            if "counts" in report:
                typer.echo("counts: " + ", ".join(f"{k}={v}" for k, v in report["counts"].items()))
        if not report["ok"]:
            raise typer.Exit(1)


@app.command()
def audit(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument(help="Engagement id.")],
    after: Annotated[int, typer.Option(help="Return events after this sequence number.")] = 0,
    limit: Annotated[int, typer.Option(min=1, max=1000)] = 100,
) -> None:
    """Show the append-only audit trail of an engagement."""
    from rtic.application.audit import list_events

    _run(
        ctx,
        lambda s: list_events(s, engagement, after_seq=after, limit=limit),
        lambda items: out.table(
            ["seq", "time", "actor", "action", "outcome", "subject"],
            [
                [e.seq, e.created_at, e.actor_id, e.action, e.outcome, e.subject_id or "-"]
                for e in items
            ],
        ),
    )


# ----------------------------------------------------------------------------- programs


@program_app.command("create")
def program_create(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument()],
    description: Annotated[str, typer.Option()] = "",
) -> None:
    """Create a program."""
    from rtic.application.engagements import CreateProgram, create_program

    _run(
        ctx,
        lambda s: create_program(s, CreateProgram(name=name, description=description)),
        out.render_program,
    )


@program_app.command("list")
def program_list(ctx: typer.Context) -> None:
    """List programs."""
    from rtic.application.engagements import list_programs

    _run(
        ctx,
        list_programs,
        lambda items: out.table(
            ["id", "name", "created"], [[p.id, p.name, p.created_at] for p in items]
        ),
    )


# ----------------------------------------------------------------------------- engagements


@engagement_app.command("create")
def engagement_create(
    ctx: typer.Context,
    program: Annotated[str, typer.Option(help="Program id or name.")],
    name: Annotated[str, typer.Option()],
    objective: Annotated[str, typer.Option()],
    owner: Annotated[str, typer.Option()],
    authorization_ref: Annotated[
        str,
        typer.Option(
            help="Reference to the written authorization (contract, SOW, program policy)."
        ),
    ],
    starts_on: Annotated[str | None, typer.Option(help="YYYY-MM-DD")] = None,
    ends_on: Annotated[str | None, typer.Option(help="YYYY-MM-DD")] = None,
) -> None:
    """Create an engagement. The creating human becomes its first scope approver."""
    from rtic.application.engagements import CreateEngagement, create_engagement, resolve_program

    def go(s: Any) -> Any:
        prog = resolve_program(s, program)
        return create_engagement(
            s,
            CreateEngagement(
                program_id=prog.id,
                name=name,
                objective=objective,
                owner=owner,
                authorization_ref=authorization_ref,
                starts_on=starts_on,
                ends_on=ends_on,
            ),
        )

    _run(ctx, go, out.render_engagement)


@engagement_app.command("list")
def engagement_list(
    ctx: typer.Context,
    program: Annotated[str | None, typer.Option(help="Filter by program id or name.")] = None,
) -> None:
    """List engagements."""
    from rtic.application.engagements import list_engagements, resolve_program

    def go(s: Any) -> Any:
        pid = resolve_program(s, program).id if program else None
        return list_engagements(s, pid)

    _run(ctx, go, out.render_engagements)


@engagement_app.command("show")
def engagement_show(ctx: typer.Context, engagement: Annotated[str, typer.Argument()]) -> None:
    """Show one engagement."""
    from rtic.application.engagements import get_engagement

    _run(ctx, lambda s: get_engagement(s, engagement), out.render_engagement)


@engagement_app.command("status")
def engagement_status(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    status: Annotated[str, typer.Argument(help="planning | active | paused | closed")],
    expected_version: Annotated[
        int, typer.Option(help="row_version you last saw (optimistic concurrency).")
    ],
) -> None:
    """Change engagement status."""
    from rtic.application.engagements import set_status
    from rtic.domain.enums import EngagementStatus
    from rtic.errors import ValidationFailed

    def go(s: Any) -> Any:
        try:
            st = EngagementStatus(status)
        except ValueError as exc:
            raise ValidationFailed(f"unknown status {status!r}") from exc
        return set_status(s, engagement, st, expected_version)

    _run(ctx, go, out.render_engagement)


@engagement_app.command("add-approver")
def engagement_add_approver(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    approver: Annotated[str, typer.Argument(help="human:<name>")],
) -> None:
    """Designate another human scope approver (approvers only)."""
    from rtic.application.engagements import add_approver

    _run(ctx, lambda s: add_approver(s, engagement, approver), out.render_engagement)


# ----------------------------------------------------------------------------- scope

_DraftOpt = Annotated[str | None, typer.Option()]


def _draft_fields(
    source_ref: str | None,
    source_sha256: str | None,
    notes: str | None,
    effective_from: str | None,
    expires_at: str | None,
    permit: list[str] | None,
    prohibit: list[str] | None,
    constraints: str | None,
    retention: str | None,
) -> Any:
    from rtic.application.scope import DraftFields

    return DraftFields(
        source_ref=source_ref,
        source_sha256=source_sha256,
        notes=notes,
        effective_from=effective_from,
        expires_at=expires_at,
        permitted_activities=permit or None,
        prohibited_activities=prohibit or None,
        constraints_text=constraints,
        retention_text=retention,
    )


@scope_app.command("draft")
def scope_draft(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    source_ref: Annotated[
        str | None, typer.Option(help="Reference to the scope document (file path, ticket, URL).")
    ] = None,
    source_sha256: _DraftOpt = None,
    notes: _DraftOpt = None,
    effective_from: Annotated[str | None, typer.Option(help="ISO date/time (UTC)")] = None,
    expires_at: Annotated[str | None, typer.Option(help="ISO date/time (UTC)")] = None,
    permit: Annotated[
        list[str] | None, typer.Option(help="Permitted activity label (repeat).")
    ] = None,
    prohibit: Annotated[
        list[str] | None, typer.Option(help="Prohibited activity label (repeat).")
    ] = None,
    constraints: Annotated[
        str | None, typer.Option(help="Time windows and other constraints.")
    ] = None,
    retention: Annotated[str | None, typer.Option(help="Data retention requirements.")] = None,
    empty: Annotated[
        bool, typer.Option(help="Start empty instead of copying the approved version.")
    ] = False,
) -> None:
    """Create a new draft scope version (copies the approved version unless --empty)."""
    from rtic.application.scope import create_draft

    fields = _draft_fields(
        source_ref,
        source_sha256,
        notes,
        effective_from,
        expires_at,
        permit,
        prohibit,
        constraints,
        retention,
    )
    _run(
        ctx, lambda s: create_draft(s, engagement, fields, copy_active=not empty), out.render_scope
    )


@scope_app.command("update")
def scope_update(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    expected_version: Annotated[int, typer.Option(help="Draft row_version you last saw.")],
    source_ref: _DraftOpt = None,
    source_sha256: _DraftOpt = None,
    notes: _DraftOpt = None,
    effective_from: _DraftOpt = None,
    expires_at: _DraftOpt = None,
    permit: Annotated[list[str] | None, typer.Option()] = None,
    prohibit: Annotated[list[str] | None, typer.Option()] = None,
    constraints: _DraftOpt = None,
    retention: _DraftOpt = None,
) -> None:
    """Edit fields of the current draft."""
    from rtic.application.scope import update_draft

    fields = _draft_fields(
        source_ref,
        source_sha256,
        notes,
        effective_from,
        expires_at,
        permit,
        prohibit,
        constraints,
        retention,
    )
    _run(ctx, lambda s: update_draft(s, engagement, fields, expected_version), out.render_scope)


@scope_app.command("add-rule")
def scope_add_rule(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    effect: Annotated[str, typer.Argument(help="include | exclude")],
    value: Annotated[
        str,
        typer.Argument(
            help="host, *.domain, CIDR, scheme://host[:port]/path, or asset id with --kind asset_id"
        ),
    ],
    kind: Annotated[
        str | None,
        typer.Option(help="host | domain_suffix | cidr | url_prefix | asset_id (default: detect)"),
    ] = None,
    ports: Annotated[str | None, typer.Option(help="e.g. 443,8000-8100")] = None,
    schemes: Annotated[str | None, typer.Option(help="e.g. https,http")] = None,
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Add an include or exclude rule to the draft."""
    from rtic.application.scope import AddRule, add_rule

    def go(s: Any) -> Any:
        return add_rule(
            s,
            engagement,
            AddRule.model_validate(
                {
                    "effect": effect,
                    "value": value,
                    "kind": kind,
                    "ports": ports,
                    "schemes": schemes,
                    "note": note,
                }
            ),
        )

    _run(
        ctx,
        go,
        lambda r: out.kv(
            [
                ("rule", r.id),
                ("effect", r.effect.value),
                ("kind", r.kind.value),
                ("normalized", r.value_norm),
            ]
        ),
    )


def _removed(fn: Callable[[Any, str, str], None], s: Any, engagement: str, rule_id: str) -> Any:
    fn(s, engagement, rule_id)
    return {"removed": rule_id}


@scope_app.command("remove-rule")
def scope_remove_rule(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    rule_id: Annotated[str, typer.Argument()],
) -> None:
    """Remove a rule from the draft."""
    from rtic.application.scope import remove_rule

    _run(
        ctx,
        lambda s: _removed(remove_rule, s, engagement, rule_id),
        lambda r: f"removed {r['removed']}",
    )


@scope_app.command("show")
def scope_show(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    version: Annotated[str, typer.Option(help="active | draft | <number> | <id>")] = "active",
) -> None:
    """Show a scope version and its rules."""
    from rtic.application.scope import get_version

    _run(ctx, lambda s: get_version(s, engagement, version), out.render_scope)


@scope_app.command("history")
def scope_history(ctx: typer.Context, engagement: Annotated[str, typer.Argument()]) -> None:
    """List all scope versions of an engagement."""
    from rtic.application.scope import list_versions

    _run(ctx, lambda s: list_versions(s, engagement), out.render_versions)


@scope_app.command("approve")
def scope_approve(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    version_id: Annotated[str, typer.Option("--version", help="Draft scope version id.")],
    expected_version: Annotated[
        int,
        typer.Option(
            help="Draft row_version you reviewed. Approval fails if the draft changed since."
        ),
    ],
) -> None:
    """Approve the draft (designated human approvers only)."""
    from rtic.application.scope import approve

    _run(ctx, lambda s: approve(s, engagement, version_id, expected_version), out.render_scope)


@scope_app.command("withdraw")
def scope_withdraw(ctx: typer.Context, engagement: Annotated[str, typer.Argument()]) -> None:
    """Withdraw (abandon) the current draft. Kept for history."""
    from rtic.application.scope import withdraw_draft

    _run(ctx, lambda s: withdraw_draft(s, engagement), out.render_scope)


@scope_app.command("classify")
def scope_classify(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    target: Annotated[str, typer.Argument(help="host, host:port, IP, URL or asset id")],
    activity: Annotated[str | None, typer.Option(help="Proposed activity label.")] = None,
    asset_id: Annotated[
        bool, typer.Option("--asset-id", help="Treat target as an opaque asset id.")
    ] = False,
    preview_draft: Annotated[
        bool,
        typer.Option("--preview-draft", help="Evaluate against the draft. Never authorizes work."),
    ] = False,
) -> None:
    """Classify a proposed target: allow, deny or needs_review (deterministic, no network)."""
    from rtic.application.scope import classify

    _run(
        ctx,
        lambda s: classify(
            s, engagement, target, activity=activity, asset_id=asset_id, preview_draft=preview_draft
        ),
        out.render_decision,
    )


# ----------------------------------------------------------------------------- imports

_ADAPTER_FOR_KIND = {
    "har": "har",
    "openapi": "openapi",
    "burp": "burp",
    "nmap": "nmap",
    "nessus": "nessus",
    "sharphound": "sharphound",
    "nuclei": "nuclei",
    "ffuf": "ffuf",
    "httpx": "httpx",
    "subfinder": "subfinder",
    "prowler": "prowler",
    "json": "inventory-json",
    "csv": "inventory-csv",
}


def _render_import(s: dict[str, Any]) -> str:
    lines = []
    if s.get("duplicate_of"):
        lines.append(f"{s['message']} (batch {s['duplicate_of']})")
    elif s.get("dry_run"):
        lines.append("DRY RUN: nothing was written")
    else:
        lines.append(f"committed batch {s['batch_id']}")
    lines.append(
        out.kv(
            [
                (
                    "source",
                    f"{s['source_name']} sha256:{s['source_sha256'][:16]}..."
                    f" ({s['source_size']} B)",
                ),
                ("adapter", f"{s['adapter']} v{s['adapter_version']}"),
                ("scope", f"v{s['scope_version_no']} ({s['scope_version_id']})"),
                ("entries", s["entries"]),
                ("accepted", f"{s['accepted']} (needs_review: {s['needs_review']})"),
                ("quarantined", f"{s['quarantined']} (out of scope or unparseable)"),
                ("dropped", s["dropped"]),
                ("rejected", s["rejected"]),
                ("new", ", ".join(f"{k}={v}" for k, v in s["new"].items())),
                ("already known", ", ".join(f"{k}={v}" for k, v in s["already_known"].items())),
                ("redactions", ", ".join(f"{k}={v}" for k, v in s["redactions"].items())),
            ]
        )
    )
    lines.append("scope by origin:")
    lines.append(
        out.table(
            ["origin", "decisions"],
            [
                [o, ", ".join(f"{k}={v}" for k, v in d.items())]
                for o, d in s["scope_by_origin"].items()
            ],
        )
    )
    h = s.get("history")
    if h:
        lines.append(
            "history: "
            + ", ".join(f"{k}={v}" for k, v in h.items())
            + ("  (see: rtic import diff)" if h.get("material_changes") else "")
        )
    if s["warnings"]:
        lines.append("warnings:")
        lines.extend(f"  - {out._safe(w)}" for w in s["warnings"][:50])
    return "\n".join(lines)


def _render_diff(d: dict[str, Any]) -> str:
    ops = d["operations"]

    def label(o: dict[str, Any]) -> str:
        gql = f" [{o['graphql_operation_name']}]" if o.get("graphql_operation_name") else ""
        return out._safe(f"{o.get('method', '?')} {o.get('origin', '')}{o.get('path', '')}{gql}")

    prev = d["previous_batch"]
    lines = [
        f"import {d['batch']['id']} ({out._safe(d['batch']['source_name'])})"
        + (f" vs previous {prev['id']}" if prev else " (first import)"),
        f"operations: new={ops['new']['total']} changed={ops['changed']['total']}"
        f" unchanged={ops['reobserved_unchanged']['total']}"
        f" not_reobserved={ops['not_reobserved']['total']}",
    ]
    for o in ops["new"]["items"]:
        lines.append(f"  + {o['id']} {label(o)}")
    for o in ops["changed"]["items"]:
        tag = "MATERIAL" if o["material"] else "info"
        lines.append(f"  ~ {o['id']} {label(o)} v{o['version_no']} [{tag}]")
        for r in o["material_reasons"]:
            lines.append(f"      - {out._safe(r)}")
        extra = {k: v for k, v in o["changes"].items() if k not in ("new_parameters",)}
        if extra:
            lines.append(f"      {out._safe(json.dumps(extra, sort_keys=True))}")
    ents = d["entities"]
    if any(ents[k]["total"] for k in ents):
        lines.append(
            f"entities: new={ents['new']['total']} changed={ents['changed']['total']}"
            f" not_reobserved={ents['not_reobserved']['total']}"
        )
        for e in ents["new"]["items"]:
            lines.append(f"  + {e['id']} {out._safe(e['object_type'] + ' ' + e['name'])}")
        for e in ents["changed"]["items"]:
            tag = "MATERIAL" if e["material"] else "info"
            lines.append(
                f"  ~ {e['id']} {out._safe(e['object_type'] + ' ' + e['name'])}"
                f" v{e['version_no']} [{tag}]"
            )
            for r in e["material_reasons"]:
                lines.append(f"      - {out._safe(r)}")
    st = d["staleness"]
    lines.append(
        f"stale: change_records={st['change_records']['total']}"
        f" affected_without_conclusion={st['affected_without_conclusion']}"
    )
    for ch in st["change_records"]["items"]:
        lines.append(
            f"  ! {ch['id']} {ch['obligation_id']} [{ch['status']}] {out._safe(ch['reason'])[:120]}"
        )
    lines.append("note: " + d["definitions"]["not_reobserved"])
    return "\n".join(lines)


@import_app.command("diff")
def import_diff_cmd(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    batch: Annotated[str | None, typer.Option(help="Import batch id (default: latest).")] = None,
    limit: Annotated[int, typer.Option()] = 50,
) -> None:
    """Explain what an import changed and which conclusions it made stale."""
    from rtic.application.history import import_diff

    _run(ctx, lambda s: import_diff(s, engagement, batch, limit=limit), _render_diff)


@import_app.command("file")
def import_file_cmd(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    path: Annotated[Path, typer.Argument(help="Local file chosen by the operator.")],
    kind: Annotated[
        str,
        typer.Option("--format", help=" | ".join(_ADAPTER_FOR_KIND)),
    ] = "har",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview: run the full pipeline and roll back.")
    ] = False,
    out_of_scope: Annotated[str, typer.Option(help="quarantine | drop")] = "quarantine",
    idempotency_key: Annotated[str | None, typer.Option()] = None,
    base_url: Annotated[
        str | None,
        typer.Option(help="openapi only: resolves relative or missing server URLs."),
    ] = None,
) -> None:
    """Import a HAR, OpenAPI, Burp XML, nmap XML, Nessus, SharpHound, Nuclei, ffuf, httpx,
    subfinder, Prowler or inventory file: redact, classify scope, commit atomically. Nothing is
    fetched or contacted."""
    from rtic.application.imports import import_file
    from rtic.errors import ValidationFailed

    def go(s: Any) -> Any:
        adapter = _ADAPTER_FOR_KIND.get(kind)
        if adapter is None:
            raise ValidationFailed("--format must be one of: " + ", ".join(_ADAPTER_FOR_KIND))
        return import_file(
            s,
            engagement,
            path,
            adapter=adapter,
            dry_run=dry_run,
            out_of_scope=out_of_scope,
            idempotency_key=idempotency_key,
            base_url=base_url,
        )

    _run(ctx, go, _render_import)


@import_app.command("list")
def import_list(ctx: typer.Context, engagement: Annotated[str, typer.Argument()]) -> None:
    """List committed import batches."""
    from rtic.application.imports import list_batches

    _run(
        ctx,
        lambda s: list_batches(s, engagement),
        lambda items: out.table(
            ["batch", "adapter", "source", "entries", "accepted", "quarantined", "rejected", "at"],
            [
                [
                    b["id"],
                    b["adapter"],
                    b["source_name"],
                    b["entries"],
                    b["accepted"],
                    b["quarantined"],
                    b["rejected"],
                    b["created_at"],
                ]
                for b in items
            ],
        ),
    )


# ----------------------------------------------------------------------------- inventory


@inventory_app.command("operations")
def inventory_operations(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    host: Annotated[str | None, typer.Option()] = None,
    method: Annotated[str | None, typer.Option()] = None,
    decision: Annotated[str | None, typer.Option(help="allow | needs_review")] = None,
    after: Annotated[str | None, typer.Option(help="Cursor from a previous page.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
) -> None:
    """List operations (method, path, GraphQL operation) with scope decision. "seen" counts
    observed traffic; "declared" counts API definition entries."""
    from rtic.application.inventory import list_operations

    def render(page: dict[str, Any]) -> str:
        body = out.table(
            ["id", "method", "path", "graphql", "scope", "seen", "declared", "params", "host"],
            [
                [
                    o["id"],
                    o["method"],
                    o["path"],
                    f"{o['graphql_operation_type'] or '?'} {o['graphql_operation_name'] or '?'}"
                    if o["protocol"] == "graphql"
                    else "-",
                    o["scope_decision"],
                    o["observation_count"],
                    o["declared_count"],
                    o["parameters"],
                    o["host"],
                ]
                for o in page["items"]
            ],
        )
        return body + (f"\nnext: --after {page['next_cursor']}" if page["next_cursor"] else "")

    _run(
        ctx,
        lambda s: list_operations(
            s, engagement, host=host, method=method, decision=decision, after=after, limit=limit
        ),
        render,
    )


@inventory_app.command("assets")
def inventory_assets(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    after: Annotated[str | None, typer.Option()] = None,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
) -> None:
    """List observed assets (hosts)."""
    from rtic.application.inventory import list_assets

    _run(
        ctx,
        lambda s: list_assets(s, engagement, after=after, limit=limit),
        lambda page: out.table(
            ["id", "kind", "identity", "interfaces", "last seen"],
            [
                [a["id"], a["kind"], a["identity_key"], a["interfaces"], a["last_seen_at"]]
                for a in page["items"]
            ],
        ),
    )


@inventory_app.command("entities")
def inventory_entities(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    kind: Annotated[str | None, typer.Option(help="directory_object | cloud_resource")] = None,
    object_type: Annotated[
        str | None, typer.Option("--type", help="e.g. user, computer, group, domain")
    ] = None,
    after: Annotated[str | None, typer.Option(help="Cursor from a previous page.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
) -> None:
    """List directory objects and cloud resources with the flags that are on."""
    from rtic.application.inventory import list_entities

    def render(page: dict[str, Any]) -> str:
        body = out.table(
            ["id", "type", "name", "asset", "flags on", "seen"],
            [
                [
                    e["id"],
                    e["object_type"],
                    e["name"],
                    e["asset"],
                    ", ".join(sorted(k for k, v in e["attributes"].items() if v is True)) or "-",
                    e["observation_count"],
                ]
                for e in page["items"]
            ],
        )
        return body + (f"\nnext: --after {page['next_cursor']}" if page["next_cursor"] else "")

    _run(
        ctx,
        lambda s: list_entities(
            s, engagement, kind=kind, object_type=object_type, after=after, limit=limit
        ),
        render,
    )


@inventory_app.command("show")
def inventory_show(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    record_id: Annotated[str, typer.Argument()],
) -> None:
    """Show any record (asset, interface, operation, parameter, evidence, source, batch)."""
    from rtic.application.inventory import get_record

    def render(r: dict[str, Any]) -> str:
        text = json.dumps(out.to_jsonable(r), indent=2, ensure_ascii=False)
        return out._safe_block(text)

    _run(ctx, lambda s: get_record(s, engagement, record_id), render)


@inventory_app.command("graph")
def inventory_graph(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    record_id: Annotated[str, typer.Argument()],
    depth: Annotated[int, typer.Option(min=1, max=3)] = 1,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 100,
) -> None:
    """Bounded relationship neighborhood of a record."""
    from rtic.application.inventory import relationships

    _run(
        ctx,
        lambda s: relationships(s, engagement, record_id, depth=depth, limit=limit),
        lambda g: (
            out.table(
                ["src", "relation", "dst"],
                [
                    [
                        f"{e['src_type']}:{e['src_id']}",
                        e["rel_type"],
                        f"{e['dst_type']}:{e['dst_id']}",
                    ]
                    for e in g["edges"]
                ],
            )
            + ("\n(truncated at limit)" if g["truncated"] else "")
        ),
    )


@inventory_app.command("search")
def inventory_search(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    query: Annotated[str, typer.Argument()],
    limit: Annotated[int, typer.Option(min=1, max=200)] = 20,
) -> None:
    """Full-text search over redacted records."""
    from rtic.application.inventory import search

    _run(
        ctx,
        lambda s: search(s, engagement, query, limit=limit),
        lambda r: out.table(
            ["type", "id", "match"],
            [[i["subject_type"], i["subject_id"], i["snippet"]] for i in r["items"]],
        ),
    )


@inventory_app.command("reindex")
def inventory_reindex(ctx: typer.Context, engagement: Annotated[str, typer.Argument()]) -> None:
    """Rebuild the search index of an engagement from canonical records."""
    from rtic.application.inventory import rebuild_search_index

    _run(
        ctx,
        lambda s: rebuild_search_index(s, engagement),
        lambda c: "reindexed: " + ", ".join(f"{k}={v}" for k, v in c.items()),
    )


# ----------------------------------------------------------------------------- packs / plan

_Eng = Annotated[str, typer.Argument(help="Engagement id.")]
_Obl = Annotated[str, typer.Argument(help="Obligation id.")]
_Expected = Annotated[int, typer.Option("--expected-version", help="row_version you last saw.")]


@pack_app.command("install")
def pack_install(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="Built-in pack name (e.g. web-api) or a .json path.")],
) -> None:
    """Install a control pack (built-in name or a local JSON file)."""
    from rtic.application.obligations import install_builtin, install_pack

    def go(s: Any) -> Any:
        p = Path(name)
        if p.suffix == ".json" and p.is_file():
            return install_pack(s, p.read_bytes())
        return install_builtin(s, name)

    _run(
        ctx,
        go,
        lambda r: (
            f"{'installed' if r['installed'] else 'already installed'}: {r['pack']} ({r['id']})"
        ),
    )


@pack_app.command("list")
def pack_list(ctx: typer.Context) -> None:
    """List installed packs."""
    from rtic.application.obligations import list_packs

    _run(
        ctx,
        list_packs,
        lambda items: out.table(
            ["id", "pack", "version", "maturity", "controls", "sha256"],
            [
                [
                    p["id"],
                    p["pack_id"],
                    p["version"],
                    p["maturity"],
                    p["controls"],
                    p["content_sha256"][:16],
                ]
                for p in items
            ],
        ),
    )


@context_app.command("create")
def context_create(
    ctx: typer.Context,
    engagement: _Eng,
    label: Annotated[str, typer.Argument(help="e.g. role:anonymous, role:user, role:admin")],
    environment: Annotated[str, typer.Option()] = "",
    description: Annotated[str, typer.Option(help="Assumptions; never credentials.")] = "",
) -> None:
    """Create an assessment context."""
    from rtic.application.obligations import CreateContext, create_context

    _run(
        ctx,
        lambda s: create_context(
            s,
            engagement,
            CreateContext(label=label, environment=environment, description=description),
        ),
        lambda r: f"context {r['label']} ({r['id']})",
    )


@context_app.command("list")
def context_list(ctx: typer.Context, engagement: _Eng) -> None:
    """List assessment contexts."""
    from rtic.application.obligations import list_contexts

    _run(
        ctx,
        lambda s: list_contexts(s, engagement),
        lambda items: out.table(
            ["id", "label", "environment", "description"],
            [[c["id"], c["label"], c["environment"], c["description"]] for c in items],
        ),
    )


@app.command()
def plan(
    ctx: typer.Context,
    engagement: _Eng,
    pack: Annotated[str, typer.Option(help="pack id, name or name@version")] = "web-api",
    context: Annotated[list[str] | None, typer.Option(help="Context label (repeat).")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    reassess: Annotated[
        bool,
        typer.Option("--reassess", help="Plan controls again that an older pack version covers."),
    ] = False,
) -> None:
    """Generate a reviewable assessment plan for in-scope subjects (never overwrites)."""
    from rtic.application.obligations import generate_plan

    def render(r: dict[str, Any]) -> str:
        return out.kv(
            [
                ("mode", "DRY RUN" if r["dry_run"] else "committed"),
                ("pack", f"{r['pack']} ({r['pack_maturity']})"),
                ("scope", f"v{r['scope_version_no']}"),
                ("contexts", ", ".join(r["contexts"])),
                ("operations", r["operations_considered"]),
                ("interfaces", r["interfaces_considered"]),
                ("entities", r["entities_considered"]),
                ("excluded", ", ".join(f"{k}={v}" for k, v in r["operations_excluded"].items())),
                ("created", r["created"]),
                ("already existing", r["already_existing"]),
                *(
                    [("kept from an older pack version", r["kept_from_other_versions"])]
                    if r["kept_from_other_versions"]
                    else []
                ),
                *(
                    [("objective changed, please re-check", ", ".join(changed))]
                    if (changed := r["kept_with_changed_objective"])
                    else []
                ),
                ("applicability", ", ".join(f"{k}={v}" for k, v in r["by_applicability"].items())),
            ]
        )

    _run(
        ctx,
        lambda s: generate_plan(
            s, engagement, pack, contexts=context, dry_run=dry_run, reassess=reassess
        ),
        render,
    )


@app.command("checklist")
def checklist_cmd(
    ctx: typer.Context,
    engagement: _Eng,
    name: Annotated[str, typer.Argument(help="wstg, asvs or api-top-10")] = "wstg",
    missing: Annotated[
        bool, typer.Option("--missing", help="Only items that are not in the plan.")
    ] = False,
) -> None:
    """A framework item by item: planned checks and their state, and what nobody planned."""
    from rtic.application.checklists import checklist

    def render(c: dict[str, Any]) -> str:
        total = c["planned"] + c["not_planned"]
        lines = [f"{c['title']}: {c['not_planned']} of {total} items are not in the plan."]
        for g in c["groups"]:
            items = [i for i in g["items"] if not (missing and i["controls"])]
            lines += ["", g["title"]] if items else []
            for i in items:
                counts = (i["counts"] or {}).items()
                state = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in counts if n)
                lines.append(f"  {i['id']:<14} {i['title']}: {state or 'not in the plan'}")
        return "\n".join([*lines, "", c["notice"]])

    _run(ctx, lambda s: checklist(s, engagement, name), render)


@app.command("coverage")
def coverage_cmd(
    ctx: typer.Context,
    engagement: _Eng,
    pack: Annotated[str | None, typer.Option()] = None,
    context: Annotated[str | None, typer.Option()] = None,
) -> None:
    """Coverage with explicit denominators, unknowns and exclusions. No overall score."""
    from rtic.application.obligations import coverage

    def render(c: dict[str, Any]) -> str:
        ex, rv = c["execution_completion"], c["evidence_reviewed_coverage"]
        lines = [
            out.kv(
                [
                    ("snapshot", c["snapshot_at"]),
                    (
                        "scope",
                        f"v{c['scope_version_no']}" if c["scope_version_no"] else "none approved",
                    ),
                    ("packs", ", ".join(c["packs"])),
                    (
                        "filters",
                        ", ".join(f"{k}={v}" for k, v in c["filters"].items() if v) or "none",
                    ),
                    (
                        "obligations",
                        f"{c['identified_obligations']} identified, "
                        f"{c['applicable']} applicable (denominator)",
                    ),
                    (
                        "execution completion",
                        f"{ex['display']}  ({ex['numerator']}/{ex['denominator']})",
                    ),
                    (
                        "evidence-reviewed",
                        f"{rv['display']}  ({rv['numerator']}/{rv['denominator']})",
                    ),
                    ("discovery completeness", c["discovery_completeness"]),
                ]
            ),
            "counts:",
        ]
        lines += [f"  {k.replace('_', ' ')}: {v}" for k, v in c["counts"].items()]
        lines.append("definitions:")
        lines += [f"  {k}: {v}" for k, v in c["definitions"].items()]
        return "\n".join(lines)

    _run(ctx, lambda s: coverage(s, engagement, pack=pack, context=context), render)


# ----------------------------------------------------------------------------- obligations


def _render_obligations(page: dict[str, Any]) -> str:
    body = out.table(
        [
            "id",
            "control",
            "context",
            "subject",
            "applic.",
            "execution",
            "outcome",
            "review",
            "fresh",
            "ev",
            "rv",
        ],
        [
            [
                o["id"],
                o["control_id"],
                o["context"],
                o["subject_label"],
                o["applicability"],
                o["execution"],
                o["outcome"],
                o["review"],
                o["freshness"],
                o["evidence_count"],
                o["row_version"],
            ]
            for o in page["items"]
        ],
    )
    return body + (f"\nnext: --after {page['next_cursor']}" if page["next_cursor"] else "")


@obligation_app.command("list")
def obligation_list(
    ctx: typer.Context,
    engagement: _Eng,
    state: Annotated[
        str | None,
        typer.Option(
            help="reviewed | concluded | stale | blocked | open | unknown | not_applicable"
        ),
    ] = None,
    applicability: Annotated[str | None, typer.Option()] = None,
    execution: Annotated[str | None, typer.Option()] = None,
    outcome: Annotated[str | None, typer.Option()] = None,
    review: Annotated[str | None, typer.Option()] = None,
    freshness: Annotated[str | None, typer.Option()] = None,
    control: Annotated[str | None, typer.Option()] = None,
    subject: Annotated[str | None, typer.Option(help="Operation id.")] = None,
    after: Annotated[str | None, typer.Option()] = None,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
) -> None:
    """List obligations (the assessment matrix) with filters."""
    from rtic.application.obligations import list_obligations

    filters = {
        k: v
        for k, v in {
            "applicability": applicability,
            "execution": execution,
            "outcome": outcome,
            "review": review,
        }.items()
        if v
    }
    _run(
        ctx,
        lambda s: list_obligations(
            s,
            engagement,
            filters=filters,
            state=state,
            control_id=control,
            subject_id=subject,
            freshness=freshness,
            after=after,
            limit=limit,
        ),
        _render_obligations,
    )


@obligation_app.command("show")
def obligation_show(ctx: typer.Context, engagement: _Eng, obligation: _Obl) -> None:
    """Show an obligation with its attempts and full history."""
    from rtic.application.obligations import get_obligation

    _run(
        ctx,
        lambda s: get_obligation(s, engagement, obligation),
        lambda r: out._safe_block(json.dumps(r, indent=2, ensure_ascii=False)),
    )


@obligation_app.command("applicability")
def obligation_applicability(
    ctx: typer.Context,
    engagement: _Eng,
    obligation: _Obl,
    value: Annotated[str, typer.Argument(help="applicable | not_applicable | unknown")],
    reason: Annotated[str, typer.Option()],
    expected_version: _Expected,
) -> None:
    """Set applicability (a reason is always required)."""
    from rtic.application.obligations import set_applicability

    _run(
        ctx,
        lambda s: set_applicability(s, engagement, obligation, value, reason, expected_version),
        lambda o: f"{o['id']}: applicability={o['applicability']} (row_version {o['row_version']})",
    )


@obligation_app.command("status")
def obligation_status(
    ctx: typer.Context,
    engagement: _Eng,
    obligation: _Obl,
    value: Annotated[
        str, typer.Argument(help="planned | in_progress | blocked | cancelled | not_assessed")
    ],
    expected_version: _Expected,
    reason: Annotated[str, typer.Option()] = "",
    blocker: Annotated[str, typer.Option()] = "",
    next_review: Annotated[str | None, typer.Option(help="ISO date for blocked items")] = None,
) -> None:
    """Change execution state. Completion is recorded with 'obligation attempt'."""
    from rtic.application.obligations import set_execution

    _run(
        ctx,
        lambda s: set_execution(
            s,
            engagement,
            obligation,
            value,
            expected_version,
            reason=reason,
            blocker=blocker,
            next_review_at=next_review,
        ),
        lambda o: f"{o['id']}: execution={o['execution']} (row_version {o['row_version']})",
    )


@obligation_app.command("attempt")
def obligation_attempt(
    ctx: typer.Context,
    engagement: _Eng,
    obligation: _Obl,
    outcome: Annotated[
        str, typer.Argument(help="no_issue_observed | issue_observed | inconclusive")
    ],
    summary: Annotated[str, typer.Option()],
    expected_version: _Expected,
    conditions: Annotated[str, typer.Option()] = "",
    limitations: Annotated[str, typer.Option()] = "",
    not_tried: Annotated[str, typer.Option(help="Variants this test left out.")] = "",
    evidence: Annotated[list[str] | None, typer.Option(help="Evidence id (repeat).")] = None,
    proof: Annotated[
        str | None, typer.Option(help="Evidence id that shows the result.", metavar="EVD")
    ] = None,
    quote: Annotated[
        str | None, typer.Option(help="Exact words in the proof. Refused when not there.")
    ] = None,
    baseline: Annotated[
        str | None, typer.Option(help="Evidence id of the normal result.", metavar="EVD")
    ] = None,
    retest: Annotated[bool, typer.Option("--retest")] = False,
    propose: Annotated[bool, typer.Option("--propose", help="Record as a proposal only.")] = False,
) -> None:
    """Record performed work (attempts are immutable; a new attempt supersedes)."""
    from rtic.application.obligations import (
        AttemptInput,
        record_attempt,
        submit_attempt_proposal,
    )

    if quote and not proof:
        raise typer.BadParameter("--quote needs --proof <evidence id>")
    use = [{"evidence_id": proof, "role": "proof", "quote": quote}] if proof else []
    if baseline:
        use.append({"evidence_id": baseline, "role": "baseline", "quote": None})

    def go(s: Any) -> Any:
        a = AttemptInput.model_validate(
            {
                "outcome": outcome,
                "summary": summary,
                "conditions": conditions,
                "limitations": limitations,
                "not_tried": not_tried,
                "evidence_ids": evidence or [],
                "evidence": use,
                "retest": retest,
            }
        )
        if propose:
            return submit_attempt_proposal(s, engagement, obligation, a)
        return record_attempt(s, engagement, obligation, a, expected_version)

    _run(
        ctx,
        go,
        lambda o: out._safe_block(
            json.dumps(
                {
                    k: o.get(k)
                    for k in (
                        "id",
                        "attempt_id",
                        "execution",
                        "outcome",
                        "review",
                        "status",
                        "row_version",
                        "warnings",
                        "note",
                    )
                    if k in o
                },
                indent=1,
            )
        ),
    )


@obligation_app.command("accept-proposal")
def obligation_accept(
    ctx: typer.Context,
    engagement: _Eng,
    attempt: Annotated[str, typer.Argument(help="Proposed attempt id.")],
    expected_version: _Expected,
) -> None:
    """Accept a proposed attempt (e.g. from an AI client) as a recorded attempt."""
    from rtic.application.obligations import accept_attempt_proposal

    _run(
        ctx,
        lambda s: accept_attempt_proposal(s, engagement, attempt, expected_version),
        lambda o: f"{o['id']}: execution={o['execution']} outcome={o['outcome']}",
    )


@obligation_app.command("review")
def obligation_review(
    ctx: typer.Context,
    engagement: _Eng,
    obligation: _Obl,
    value: Annotated[str, typer.Argument(help="in_review | accepted | disputed | rejected")],
    expected_version: _Expected,
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Human review of a completed or not-applicable obligation."""
    from rtic.application.obligations import review_obligation

    _run(
        ctx,
        lambda s: review_obligation(s, engagement, obligation, value, note, expected_version),
        lambda o: f"{o['id']}: review={o['review']} (row_version {o['row_version']})",
    )


# ----------------------------------------------------------------------------- findings


@finding_app.command("create")
def finding_create(
    ctx: typer.Context,
    engagement: _Eng,
    title: Annotated[str, typer.Option()],
    description: Annotated[str, typer.Option()] = "",
    impact: Annotated[str, typer.Option()] = "",
    remediation: Annotated[str, typer.Option()] = "",
    severity: Annotated[str | None, typer.Option()] = None,
    severity_basis: Annotated[
        str, typer.Option(help="Reason for the severity; needed when it differs from CVSS.")
    ] = "",
    cvss: Annotated[
        str, typer.Option(help="CVSS 3.1 or 4.0 vector; sets the severity unless one is given.")
    ] = "",
    cwe: Annotated[str, typer.Option(help="Weakness, e.g. CWE-639")] = "",
    attempt: Annotated[list[str] | None, typer.Option()] = None,
    evidence: Annotated[list[str] | None, typer.Option()] = None,
    contradicting: Annotated[list[str] | None, typer.Option()] = None,
) -> None:
    """Create a draft finding linked to attempts and evidence."""
    from rtic.application.obligations import FindingInput, create_finding

    _run(
        ctx,
        lambda s: create_finding(
            s,
            engagement,
            FindingInput(
                title=title,
                description=description,
                impact=impact,
                remediation=remediation,
                severity=severity,
                severity_basis=severity_basis,
                cvss_vector=cvss or None,
                cwe_id=cwe or None,
                attempt_ids=attempt or [],
                evidence_ids=evidence or [],
                contradicting_evidence_ids=contradicting or [],
            ),
        ),
        lambda f: f"draft finding {f['id']}: {out._safe(f['title'])}",
    )


@finding_app.command("edit")
def finding_edit(
    ctx: typer.Context,
    engagement: _Eng,
    finding: Annotated[str, typer.Argument()],
    expected_version: _Expected,
    title: Annotated[str | None, typer.Option()] = None,
    description: Annotated[str | None, typer.Option()] = None,
    impact: Annotated[str | None, typer.Option()] = None,
    remediation: Annotated[str | None, typer.Option()] = None,
    severity: Annotated[str | None, typer.Option(help="Empty text clears it.")] = None,
    severity_basis: Annotated[str | None, typer.Option()] = None,
    cvss: Annotated[str | None, typer.Option(help="CVSS vector; empty text clears it.")] = None,
    cwe: Annotated[str | None, typer.Option(help="Weakness; empty text clears it.")] = None,
) -> None:
    """Change a draft finding. Only the options that are given change."""
    from rtic.application.obligations import FindingUpdate, update_finding

    given: dict[str, Any] = {
        "title": title,
        "description": description,
        "impact": impact,
        "remediation": remediation,
        "severity": severity,
        "severity_basis": severity_basis,
        "cvss_vector": cvss,
        "cwe_id": cwe,
    }
    changes = {k: v for k, v in given.items() if v is not None}
    for key in ("severity", "cvss_vector", "cwe_id"):
        if changes.get(key) == "":
            changes[key] = None
    _run(
        ctx,
        lambda s: update_finding(
            s, engagement, finding, FindingUpdate(**changes), expected_version
        ),
        lambda f: f"finding {f['id']}: saved (row_version {f['row_version']})",
    )


@finding_app.command("list")
def finding_list(ctx: typer.Context, engagement: _Eng) -> None:
    """List findings."""
    from rtic.application.obligations import list_findings

    _run(
        ctx,
        lambda s: list_findings(s, engagement),
        lambda items: out.table(
            ["id", "status", "severity", "cvss", "cwe", "source", "title"],
            [
                [
                    f["id"],
                    f["status"],
                    f["severity"] or "-",
                    f"{f['cvss']['score']} (v{f['cvss']['version']})" if f["cvss"] else "-",
                    f["cwe_id"] or "-",
                    f["source"],
                    f["title"],
                ]
                for f in items
            ],
        ),
    )


@finding_app.command("review")
def finding_review(
    ctx: typer.Context,
    engagement: _Eng,
    finding: Annotated[str, typer.Argument()],
    decision: Annotated[str, typer.Argument(help="confirmed | rejected")],
    expected_version: _Expected,
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Confirm (requires reviewed evidence) or reject a draft finding."""
    from rtic.application.obligations import review_finding

    _run(
        ctx,
        lambda s: review_finding(s, engagement, finding, decision, note, expected_version),
        lambda f: f"finding {f['id']}: {f['status']}",
    )


@finding_app.command("retests")
def finding_retests(ctx: typer.Context, engagement: _Eng) -> None:
    """Confirmed findings: gone, still there or not retested, and whose risk was accepted."""
    from rtic.application.retests import list_retests

    def risk(r: dict[str, Any] | None) -> str:
        if r is None:
            return "-"
        return f"{r['owner']}, {'until' if r['active'] else 'ended'} {r['until']}"

    _run(
        ctx,
        lambda s: list_retests(s, engagement),
        lambda d: out.table(
            ["id", "severity", "retest", "risk accepted", "title"],
            [
                [f["id"], f["severity"] or "-", f["label"], risk(f["risk"]), f["title"]]
                for f in d["items"]
            ],
        ),
    )


@finding_app.command("accept-risk")
def finding_accept_risk(
    ctx: typer.Context,
    engagement: _Eng,
    finding: Annotated[str, typer.Argument()],
    owner: Annotated[str, typer.Option(help="Who accepts the risk.")],
    reason: Annotated[str, typer.Option()],
    until: Annotated[str, typer.Option(help="Last day, YYYY-MM-DD, at most a year ahead.")],
) -> None:
    """Record that somebody accepts the risk of a confirmed finding until a day."""
    from rtic.application.retests import RiskInput, accept_risk

    values = {"owner": owner, "reason": reason, "until": until}
    _run(
        ctx,
        lambda s: accept_risk(s, engagement, finding, RiskInput.model_validate(values)),
        lambda f: f"finding {f['id']}: risk accepted until {f['since']['risk']['until']}",
    )


@finding_app.command("end-risk")
def finding_end_risk(
    ctx: typer.Context,
    engagement: _Eng,
    finding: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option(help="Why the risk is no longer accepted.")],
) -> None:
    """End an accepted risk before its day."""
    from rtic.application.retests import end_risk

    _run(
        ctx,
        lambda s: end_risk(s, engagement, finding, note),
        lambda f: f"finding {f['id']}: risk no longer accepted",
    )


# ----------------------------------------------------------------------------- scanner results

_Results = Annotated[list[str], typer.Argument(help="Scanner result IDs (res_...).")]


@result_app.command("list")
def result_list(
    ctx: typer.Context,
    engagement: _Eng,
    status: Annotated[str | None, typer.Option(help="new | dismissed | promoted")] = None,
    severity: Annotated[str | None, typer.Option()] = None,
    tool: Annotated[str | None, typer.Option()] = None,
    latest: Annotated[
        bool | None,
        typer.Option("--latest/--not-latest", help="Seen in the tool's latest import, or not."),
    ] = None,
    after: Annotated[str | None, typer.Option(help="Cursor from the previous page.")] = None,
    limit: Annotated[int, typer.Option()] = 50,
) -> None:
    """What scanners reported, most severe first. Results are not findings."""
    from rtic.application.scanner_results import list_results

    def render(page: dict[str, Any]) -> str:
        counts = ", ".join(f"{n} {k}" for k, n in page["counts"].items())
        rows = [
            [r["id"], r["severity"] or "-", r["status"], r["rule_id"], r["target"], r["sightings"]]
            for r in page["items"]
        ]
        table = out.table(["id", "severity", "status", "rule", "target", "seen"], rows)
        more = f"\nnext page: --after {page['next_cursor']}" if page["next_cursor"] else ""
        return f"{counts}\n{table}{more}"

    _run(
        ctx,
        lambda s: list_results(
            s,
            engagement,
            status=status,
            severity=severity,
            tool=tool,
            latest=latest,
            after=after,
            limit=limit,
        ),
        render,
    )


@result_app.command("dismiss")
def result_dismiss(
    ctx: typer.Context, engagement: _Eng, results: _Results, reason: Annotated[str, typer.Option()]
) -> None:
    """Set results aside with a reason. They stay recorded."""
    from rtic.application.scanner_results import dismiss

    _run(
        ctx,
        lambda s: dismiss(s, engagement, results, reason),
        lambda r: f"{len(r['dismissed'])} dismissed",
    )


@result_app.command("reopen")
def result_reopen(ctx: typer.Context, engagement: _Eng, results: _Results) -> None:
    """Undo a dismissal, or a promotion whose findings were all rejected."""
    from rtic.application.scanner_results import reopen

    _run(
        ctx,
        lambda s: reopen(s, engagement, results),
        lambda r: f"{len(r['reopened'])} reopened",
    )


@result_app.command("promote")
def result_promote(ctx: typer.Context, engagement: _Eng, results: _Results) -> None:
    """Make one draft finding from one or more results."""
    from rtic.application.scanner_results import promote

    _run(
        ctx,
        lambda s: promote(s, engagement, results),
        lambda f: f"draft finding {f['id']}: {out._safe(f['title'])}",
    )


# ----------------------------------------------------------------------------- mcp / proposals


@mcp_app.command("serve")
def mcp_serve(
    ctx: typer.Context,
    actor: Annotated[
        str,
        typer.Option(
            "--actor",
            envvar="RTIC_MCP_ACTOR",
            help="Fixed identity of the connecting client, e.g. agent:claude-code (agent only).",
        ),
    ],
    engagement: Annotated[
        list[str] | None, typer.Option(help="Restrict the server to these engagement ids (repeat).")
    ] = None,
    allow_setup: Annotated[
        bool,
        typer.Option(
            "--allow-setup",
            envvar="RTIC_MCP_ALLOW_SETUP",
            help="Let the agent create programs/engagements, draft scope, import files, install "
            "packs and generate plans. Approval, review and export stay human-only.",
        ),
    ] = False,
    operator: Annotated[
        str | None,
        typer.Option(
            help="Human who launched this server; approver of engagements the agent creates. "
            "Default: $RTIC_ACTOR or human:<os user>."
        ),
    ] = None,
    import_root: Annotated[
        list[Path] | None,
        typer.Option(
            "--import-root",
            exists=True,
            file_okay=False,
            help="Folder the agent may import from with --allow-setup (repeat). Without it, "
            "import_file is refused.",
        ),
    ] = None,
) -> None:
    """Run the MCP server on stdio (read and draft tools; no target actions)."""
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    try:
        from rtic.interfaces.mcp.server import serve
    except ImportError:
        typer.echo(
            "error: MCP support is not installed; install with: pip install 'rtic[mcp]'", err=True
        )
        raise typer.Exit(6) from None
    with _errors(opts):
        serve(
            workspace_paths(opts.workspace),
            actor,
            frozenset(engagement) if engagement else None,
            allow_setup=allow_setup,
            operator=operator or _default_actor(),
            import_roots=tuple(p.resolve() for p in import_root or ()),
        )


@app.command("watch")
def watch_cmd(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Argument()],
    folder: Annotated[Path, typer.Argument(help="Folder to watch for new exports.")],
    interval: Annotated[float, typer.Option(help="Seconds between scans.", min=1, max=3600)] = 5,
    once: Annotated[
        bool, typer.Option("--once", help="Scan once (with settling) and exit.")
    ] = False,
    base_url: Annotated[
        str | None, typer.Option(help="For OpenAPI files with relative servers.")
    ] = None,
    settle: Annotated[
        float, typer.Option(help="A file must be unchanged this long before import.", min=0)
    ] = 2.0,
) -> None:
    """Auto-import: watch a folder and import new HAR, Burp XML, OpenAPI and inventory files.

    Each file goes through the normal import pipeline as you. Files are never moved or deleted,
    symlinks and subfolders are ignored, and identical content is imported only once."""
    from rtic.application.context import open_context
    from rtic.application.watch import Watcher, WatchResult
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)

    def show(r: WatchResult) -> None:
        if opts.as_json:
            typer.echo(json.dumps(r.as_dict(), sort_keys=True))
            return
        s = r.summary
        if r.status == "imported":
            typer.echo(
                f"imported   {r.path} ({r.adapter}): {s.get('entries')} entries, "
                f"{s.get('accepted')} accepted, {s.get('quarantined')} quarantined, "
                f"{s.get('rejected')} rejected -> {s.get('batch_id')}"
            )
        else:
            typer.echo(f"{r.status:<10} {r.path}" + (f": {r.detail}" if r.detail else ""))

    with _errors(opts):
        sctx = open_context(workspace_paths(opts.workspace), opts.actor)
        try:
            w = Watcher(sctx, engagement, folder, base_url=base_url, settle_seconds=settle)
            if once:
                for r in w.scan_settled():
                    show(r)
                return
            if not opts.as_json:
                typer.echo(
                    f"watching {w.folder} for engagement {w.eid} every {interval:g}s; Ctrl+C stops"
                )
            with suppress(KeyboardInterrupt):
                w.run(show, interval=interval)
        finally:
            sctx.close()


@app.command("ui")
def ui(
    ctx: typer.Context,
    port: Annotated[int, typer.Option(help="TCP port; 0 picks a free one.", min=0, max=65535)] = 0,
    host: Annotated[str, typer.Option(help="Loopback address only: 127.0.0.1 or ::1.")] = (
        "127.0.0.1"
    ),
    open_browser: Annotated[
        bool, typer.Option("--open", help="Open the login URL in the default browser.")
    ] = False,
) -> None:
    """Run the local workbench (browser UI) as the current human actor. Loopback only."""
    from rtic.interfaces.web.server import serve
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    with _errors(opts):
        serve(
            workspace_paths(opts.workspace),
            opts.actor,
            host=host,
            port=port,
            open_browser=open_browser,
        )


@proposal_app.command("list")
def proposal_list(
    ctx: typer.Context,
    engagement: _Eng,
    status: Annotated[str | None, typer.Option(help="open | accepted | rejected | all")] = "open",
    kind: Annotated[str | None, typer.Option(help="observation | review_note | obligation")] = None,
) -> None:
    """List proposals and attempt proposals awaiting a human decision."""
    from rtic.application.proposals import list_proposals

    _run(
        ctx,
        lambda s: list_proposals(
            s, engagement, status=None if status == "all" else status, kind=kind
        ),
        lambda items: out.table(
            ["id", "kind", "status", "source", "subject", "text"],
            [
                [
                    p["id"],
                    p["kind"],
                    p["status"],
                    p["source"],
                    p["subject_id"] or "-",
                    p["text"][:80],
                ]
                for p in items
            ],
        ),
    )


@proposal_app.command("accept")
def proposal_accept(
    ctx: typer.Context,
    engagement: _Eng,
    proposal: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Accept a proposal (an obligation proposal creates the obligation)."""
    from rtic.application.proposals import decide_proposal

    _run(
        ctx,
        lambda s: decide_proposal(s, engagement, proposal, True, note),
        lambda p: f"{p['id']}: accepted" + (f" -> {p['result_id']}" if p["result_id"] else ""),
    )


@proposal_app.command("reject")
def proposal_reject(
    ctx: typer.Context,
    engagement: _Eng,
    proposal: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()],
) -> None:
    """Reject a proposal (a note is required)."""
    from rtic.application.proposals import decide_proposal

    _run(
        ctx,
        lambda s: decide_proposal(s, engagement, proposal, False, note),
        lambda p: f"{p['id']}: rejected",
    )


# ----------------------------------------------------------------------------- history


@inventory_app.command("versions")
def inventory_versions(
    ctx: typer.Context, engagement: _Eng, record: Annotated[str, typer.Argument()]
) -> None:
    """Observed-state versions of an asset or operation (newest first)."""
    from rtic.application.history import list_versions

    _run(
        ctx,
        lambda s: list_versions(s, engagement, record),
        lambda r: out.table(
            ["version", "id", "batch", "material", "changes"],
            [
                [
                    v["version_no"],
                    v["id"],
                    v["import_batch_id"],
                    "yes" if v["material"] else "no",
                    out._safe(json.dumps(v["changes"], sort_keys=True))[:100],
                ]
                for v in r["items"]
            ],
        ),
    )


def _render_change(c: dict[str, Any]) -> str:
    return out.kv(
        [
            ("id", c["id"]),
            ("obligation", c["obligation_id"]),
            ("status", c["status"]),
            ("cause", f"{c['cause_type']} {c['cause_id']}"),
            ("reason", out._safe(c["reason"])),
            ("freshness before", c["freshness_before"]),
            ("detected", c["detected_at"]),
            ("decided", c["decided_at"] or "-"),
            ("note", out._safe(c["decision_note"]) or "-"),
            ("resolved by", c["resolved_by_attempt"] or "-"),
            ("row_version", c["row_version"]),
        ]
    )


@change_app.command("list")
def change_list(
    ctx: typer.Context,
    engagement: _Eng,
    status: Annotated[
        str | None, typer.Option(help="open | confirmed | dismissed | resolved")
    ] = None,
    obligation: Annotated[str | None, typer.Option()] = None,
    limit: Annotated[int, typer.Option()] = 50,
) -> None:
    """List change records (why obligations became stale)."""
    from rtic.application.history import list_changes

    _run(
        ctx,
        lambda s: list_changes(s, engagement, status=status, obligation_id=obligation, limit=limit),
        lambda r: out.table(
            ["id", "obligation", "status", "reason"],
            [
                [c["id"], c["obligation_id"], c["status"], out._safe(c["reason"])[:90]]
                for c in r["items"]
            ],
        ),
    )


@change_app.command("show")
def change_show(
    ctx: typer.Context, engagement: _Eng, change: Annotated[str, typer.Argument()]
) -> None:
    """Show one change record."""
    from rtic.application.history import get_change

    _run(ctx, lambda s: get_change(s, engagement, change), _render_change)


@change_app.command("confirm")
def change_confirm(
    ctx: typer.Context,
    engagement: _Eng,
    change: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()],
    expected: _Expected,
) -> None:
    """Confirm that a change matters: the obligation needs a retest (human reviewers only)."""
    from rtic.application.history import decide_change

    _run(
        ctx,
        lambda s: decide_change(s, engagement, change, "confirm", note, expected),
        _render_change,
    )


@change_app.command("dismiss")
def change_dismiss(
    ctx: typer.Context,
    engagement: _Eng,
    change: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()],
    expected: _Expected,
) -> None:
    """Dismiss a change as a false alarm; the prior conclusion becomes current again."""
    from rtic.application.history import decide_change

    _run(
        ctx,
        lambda s: decide_change(s, engagement, change, "dismiss", note, expected),
        _render_change,
    )


def _render_task(t: dict[str, Any]) -> str:
    return out.kv(
        [
            ("id", t["id"]),
            ("kind", t["kind"]),
            ("title", out._safe(t["title"])),
            ("subject", t["subject_id"] or "-"),
            ("status", t["effective_status"]),
            ("holder", t["claimed_by_label"] or "-"),
            ("lease expires", t["lease_expires_at"] or "-"),
            ("claims", t["claim_count"]),
            ("note", out._safe(t["note"]) or "-"),
        ]
    )


@task_app.command("list")
def task_list(
    ctx: typer.Context,
    engagement: _Eng,
    status: Annotated[
        str | None, typer.Option(help="available | open | claimed | done | cancelled")
    ] = None,
    kind: Annotated[str | None, typer.Option()] = None,
    limit: Annotated[int, typer.Option()] = 50,
) -> None:
    """List review tasks."""
    from rtic.application.tasks import list_tasks

    _run(
        ctx,
        lambda s: list_tasks(s, engagement, status=status, kind=kind, limit=limit),
        lambda r: out.table(
            ["id", "kind", "status", "holder", "lease expires", "title"],
            [
                [
                    t["id"],
                    t["kind"],
                    t["effective_status"],
                    t["claimed_by_label"] or "-",
                    t["lease_expires_at"] or "-",
                    out._safe(t["title"])[:60],
                ]
                for t in r["items"]
            ],
        ),
    )


@task_app.command("show")
def task_show(ctx: typer.Context, engagement: _Eng, task: Annotated[str, typer.Argument()]) -> None:
    """Show one task and its lease."""
    from rtic.application.tasks import get_task

    _run(ctx, lambda s: get_task(s, engagement, task), _render_task)


@task_app.command("create")
def task_create(
    ctx: typer.Context,
    engagement: _Eng,
    title: Annotated[str, typer.Option()],
    kind: Annotated[str, typer.Option()] = "documentation",
    subject: Annotated[str | None, typer.Option()] = None,
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Create a review or documentation task."""
    from rtic.application.tasks import CreateTask, create_task

    _run(
        ctx,
        lambda s: create_task(
            s, engagement, CreateTask(kind=kind, title=title, subject_id=subject, note=note)
        ),
        _render_task,
    )


@task_app.command("claim")
def task_claim(
    ctx: typer.Context,
    engagement: _Eng,
    task: Annotated[str, typer.Argument()],
    lease_seconds: Annotated[int, typer.Option()] = 900,
) -> None:
    """Claim a task (bounded lease; renews your own claim)."""
    from rtic.application.tasks import claim

    _run(ctx, lambda s: claim(s, engagement, task, lease_seconds), _render_task)


@task_app.command("release")
def task_release(
    ctx: typer.Context,
    engagement: _Eng,
    task: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Release a task you hold."""
    from rtic.application.tasks import release

    _run(ctx, lambda s: release(s, engagement, task, note), _render_task)


@task_app.command("done")
def task_done(
    ctx: typer.Context,
    engagement: _Eng,
    task: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()] = "",
) -> None:
    """Mark a task done (humans)."""
    from rtic.application.tasks import close

    _run(ctx, lambda s: close(s, engagement, task, "done", note), _render_task)


@task_app.command("cancel")
def task_cancel(
    ctx: typer.Context,
    engagement: _Eng,
    task: Annotated[str, typer.Argument()],
    note: Annotated[str, typer.Option()],
) -> None:
    """Cancel a task (humans; a note is required)."""
    from rtic.application.tasks import close

    _run(ctx, lambda s: close(s, engagement, task, "cancelled", note), _render_task)


# ----------------------------------------------------------------------------- portability


@app.command("export")
def export_cmd(
    ctx: typer.Context,
    engagement: _Eng,
    output: Annotated[Path, typer.Option(help="Destination .rticx file.")],
    overwrite: Annotated[bool, typer.Option("--overwrite")] = False,
) -> None:
    """Export a redacted, verifiable engagement archive (humans only; audited)."""
    from rtic.application.portability import export_engagement

    _run(
        ctx,
        lambda s: export_engagement(s, engagement, output, overwrite=overwrite),
        lambda r: (
            f"exported {r['path']}\nsha256 {r['sha256']}\n"
            + ", ".join(f"{k}={v}" for k, v in r["tables"].items() if v)
        ),
    )


@app.command("brief")
def brief_cmd(ctx: typer.Context, engagement: _Eng) -> None:
    """Where an engagement stands: accepted results first, then open work and next steps."""
    from rtic.application.briefing import engagement_brief

    def render(b: dict[str, Any]) -> str:
        e, a, s = b["engagement"], b["accepted"], b["scope"]
        reviewed = b["coverage"]["evidence_reviewed_coverage"]
        text = [
            out.kv(
                [
                    ("engagement", f"{e['name']} ({e['status']})"),
                    (
                        "scope",
                        f"v{s['version_no']}, expires {s['expires_at'] or 'never'}"
                        if s
                        else "none approved",
                    ),
                    (
                        "reviewed",
                        f"{reviewed['numerator']} of {reviewed['denominator']} applicable checks",
                    ),
                ]
            ),
            "",
            f"ACCEPTED: {a['findings_total']} findings, {a['results_total']} results",
        ]
        if a["findings"]:
            text.append(
                out.table(
                    ["severity", "finding", "id"],
                    [[f["severity"] or "-", f["title"], f["id"]] for f in a["findings"]],
                )
            )
        if a["results"]:
            text.append(
                out.table(
                    ["result", "control", "where", "id"],
                    [[r["outcome"], r["control_id"], r["subject"], r["id"]] for r in a["results"]],
                )
            )
        text += ["", "NEXT"]
        for i, x in enumerate(b["next_steps"], 1):
            n = f" ({x['count']})" if x["count"] > 1 else ""
            text += [f"{i}. {x['what']}{n}", f"   {x['command']}"]
        return "\n".join(text)

    _run(ctx, lambda s: engagement_brief(s, engagement), render)


@app.command("report")
def report_cmd(
    ctx: typer.Context,
    engagement: _Eng,
    output: Annotated[Path | None, typer.Option(help="Destination file.")] = None,
    kind: Annotated[
        str | None,
        typer.Option(
            "--format",
            help="html | markdown | json | csv-obligations | csv-findings. Default: html for "
            "an .html file, otherwise markdown.",
        ),
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Only list what to settle before sending a report.")
    ] = False,
    overwrite: Annotated[bool, typer.Option("--overwrite")] = False,
) -> None:
    """Write a report (humans only; audited). HTML is one safe file that needs no network; CSV is
    spreadsheet-safe; Markdown is escaped."""
    from rtic.application.reports import report_checks, write_report

    def checks(r: dict[str, Any]) -> str:
        rows = [[x["level"], x["count"], x["message"], " ".join(x["ids"][:3])] for x in r["items"]]
        verdict = "nothing to fix" if r["ready"] else "fix the items marked 'fix' before sending"
        text = out.table(["level", "count", "what", "first ids"], rows) + "\n" if rows else ""
        text += f"passed: {len(r['passed'])} checks\n"
        for x in r["skipped"]:
            text += f"skipped: {x['code']} ({out._safe(x['reason'])})\n"
        return text + verdict

    if check:
        _run(ctx, lambda s: report_checks(s, engagement), checks)
        return
    if output is None:
        raise typer.BadParameter("give --output FILE, or --check", param_hint="--output")
    fmt = kind or ("html" if output.suffix.lower() in (".html", ".htm") else "markdown")
    _run(
        ctx,
        lambda s: write_report(s, engagement, output, fmt, overwrite=overwrite),
        lambda r: f"wrote {r['format']} report {r['path']} ({r['bytes']} bytes)",
    )


@app.command("restore")
def restore_cmd(
    ctx: typer.Context, archive_path: Annotated[Path, typer.Argument(help=".rticx archive")]
) -> None:
    """Restore an engagement archive into the selected (fresh) workspace and verify it."""
    from rtic.application.portability import restore_archive

    def render(r: dict[str, Any]) -> str:
        status = "VERIFIED" if r["verified"] else "VERIFICATION FAILED"
        return out.kv(
            [
                ("result", status),
                ("engagement", r["engagement_id"]),
                ("evidence hashes checked", r["evidence_checked"]),
                ("count mismatches", json.dumps(r["count_mismatches"]) or "-"),
                ("hash failures", len(r["evidence_hash_failures"])),
                ("integrity", r["integrity"]),
                ("remapped", json.dumps(r["remapped"])),
            ]
        )

    _run(ctx, lambda s: restore_archive(s, archive_path), render)


@app.command("backup")
def backup_cmd(
    ctx: typer.Context, output: Annotated[Path, typer.Option(help="New backup directory.")]
) -> None:
    """Consistent workspace backup (database + redaction key + manifest)."""
    from rtic.application.portability import backup_workspace

    _run(
        ctx,
        lambda s: backup_workspace(s, output),
        lambda r: (
            f"backup written to {r['path']}\ncounts: "
            + ", ".join(f"{k}={v}" for k, v in r["counts"].items())
        ),
    )


@app.command("restore-backup")
def restore_backup_cmd(ctx: typer.Context, backup_dir: Annotated[Path, typer.Argument()]) -> None:
    """Restore a backup into a NEW workspace (select it with --workspace) and verify it."""
    from rtic.application.portability import restore_backup
    from rtic.storage.paths import workspace_paths

    opts = _opts(ctx)
    with _errors(opts):
        result = restore_backup(backup_dir, workspace_paths(opts.workspace))
        if opts.as_json:
            out.emit_json({"ok": result["verified"], "result": result})
        else:
            typer.echo(
                ("VERIFIED" if result["verified"] else "VERIFICATION FAILED")
                + f": workspace '{result['workspace']}' at {result['path']}"
            )
        if not result["verified"]:
            raise typer.Exit(1)


def run() -> None:  # pragma: no cover - console entry convenience
    app()
    sys.exit(0)
