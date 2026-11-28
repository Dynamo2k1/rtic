"""Shared builders for tests. Synthetic data only (.test / .example / RFC 5737)."""

from __future__ import annotations

from rtic.application import engagements as eng_svc
from rtic.application import scope as scope_svc
from rtic.application.context import ServiceContext, open_context
from rtic.application.workspace import init_workspace
from rtic.domain.models import Engagement, ScopeVersion
from rtic.storage.paths import WorkspacePaths, workspace_paths


def workspace(name: str = "default") -> WorkspacePaths:
    paths = workspace_paths(name)
    init_workspace(paths)
    return paths


def ctx(paths: WorkspacePaths, actor: str = "human:alice", **kw: object) -> ServiceContext:
    return open_context(paths, actor, **kw)  # type: ignore[arg-type]


def engagement(c: ServiceContext, name: str = "Acme web", program: str = "Acme") -> Engagement:
    try:
        prog = eng_svc.resolve_program(c, program)
    except Exception:
        prog = eng_svc.create_program(c, eng_svc.CreateProgram(name=program))
    return eng_svc.create_engagement(
        c,
        eng_svc.CreateEngagement(
            program_id=prog.id,
            name=name,
            objective="Assess the synthetic web app",
            owner="alice",
            authorization_ref="SOW-TEST-001",
        ),
    )


def approved_scope(
    c: ServiceContext,
    eng: Engagement,
    includes: list[str] | tuple[str, ...] = (
        "app.example.test",
        "*.api.example.test",
        "192.0.2.0/24",
    ),
    excludes: list[str] | tuple[str, ...] = ("admin.api.example.test",),
    **draft_fields: object,
) -> ScopeVersion:
    fields = scope_svc.DraftFields(source_ref="fixtures/scope-doc.md", **draft_fields)  # type: ignore[arg-type]
    scope_svc.create_draft(c, eng.id, fields)
    for v in includes:
        scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="include", value=v))  # type: ignore[arg-type]
    for v in excludes:
        scope_svc.add_rule(c, eng.id, scope_svc.AddRule(effect="exclude", value=v))  # type: ignore[arg-type]
    draft = scope_svc.get_version(c, eng.id, "draft")
    return scope_svc.approve(c, eng.id, draft.id, draft.row_version)


def workspace_paths_only(name: str) -> WorkspacePaths:
    """Paths for a workspace that does not exist yet (e.g. a restore target)."""
    return workspace_paths(name)
