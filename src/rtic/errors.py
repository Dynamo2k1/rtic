"""Typed, transport-safe errors.

Every error carries a stable machine-readable ``code`` and a message that is safe to show to
humans and to MCP clients. Messages must never include secrets or raw imported content.
"""

from __future__ import annotations

from typing import Any


class RticError(Exception):
    code = "error"

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


class NotFound(RticError):
    code = "not_found"


class PermissionDenied(RticError):
    code = "permission_denied"


class ValidationFailed(RticError):
    code = "validation_failed"


class Conflict(RticError):
    """Optimistic-concurrency mismatch or uniqueness conflict."""

    code = "conflict"


class InvalidTransition(RticError):
    code = "invalid_transition"


class WorkspaceError(RticError):
    code = "workspace_error"


class MigrationError(RticError):
    code = "migration_error"
