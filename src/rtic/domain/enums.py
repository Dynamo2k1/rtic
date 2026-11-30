from __future__ import annotations

from enum import StrEnum


class ActorKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"


class EngagementStatus(StrEnum):
    PLANNING = "planning"
    ACTIVE = "active"
    PAUSED = "paused"
    CLOSED = "closed"


class ScopeStatus(StrEnum):
    DRAFT = "draft"
    APPROVED = "approved"
    SUPERSEDED = "superseded"
    WITHDRAWN = "withdrawn"


class RuleEffect(StrEnum):
    INCLUDE = "include"
    EXCLUDE = "exclude"


class RuleKind(StrEnum):
    HOST = "host"  # exact hostname or IP literal
    DOMAIN_SUFFIX = "domain_suffix"  # written "*.example.test": strict subdomains only
    CIDR = "cidr"  # IPv4/IPv6 network
    URL_PREFIX = "url_prefix"  # scheme://host[:port]/path prefix on segment boundaries
    ASSET_ID = "asset_id"  # exact, case-sensitive opaque identifier (e.g. cloud ARN)


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_REVIEW = "needs_review"


class Permission(StrEnum):
    VIEW = "view"
    DRAFT = "draft"
    SETUP = "setup"  # programs, engagements, scope drafts, packs, contexts, plans
    CLAIM_TASK = "claim_task"
    IMPORT = "import"
    EDIT = "edit"
    APPROVE_SCOPE = "approve_scope"
    REVIEW = "review"
    EVIDENCE_RAW_ACCESS = "evidence_raw_access"
    RETENTION_ADMIN = "retention_admin"
    EXPORT = "export"
