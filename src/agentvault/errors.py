"""Typed errors with stable process exit codes.

The CLI maps these to exit codes so scripts can rely on them:

0 success, 1 validation failure, 2 usage/configuration, 3 authorization
required, 4 integrity failure, 5 not found, 6 conflict, 7 approval invalid,
8 workflow paused, 9 sandbox unavailable or unverified.
"""

from __future__ import annotations

from typing import Any


class AgentVaultError(Exception):
    """Base class for all expected, user-facing failures."""

    exit_code = 1
    code = "error"

    def __init__(
        self,
        message: str,
        *,
        hint: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "ok": False,
            "error": self.code,
            "message": self.message,
            "exit_code": self.exit_code,
        }
        if self.hint:
            data["hint"] = self.hint
        if self.details:
            data["details"] = self.details
        return data


class UsageError(AgentVaultError):
    exit_code = 2
    code = "usage_error"


class ConfigError(AgentVaultError):
    exit_code = 2
    code = "config_error"


class ValidationError(AgentVaultError):
    exit_code = 1
    code = "validation_error"


class NotFoundError(AgentVaultError):
    exit_code = 5
    code = "not_found"


class ConflictError(AgentVaultError):
    exit_code = 6
    code = "conflict"


class IntegrityError(AgentVaultError):
    exit_code = 4
    code = "integrity_error"


class AuthorizationRequired(AgentVaultError):
    exit_code = 3
    code = "authorization_required"

    def __init__(
        self,
        message: str,
        *,
        approval_id: str | None = None,
        hint: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, hint=hint, details=details)
        self.approval_id = approval_id
        if approval_id:
            self.details.setdefault("approval_id", approval_id)


class ApprovalInvalid(AgentVaultError):
    exit_code = 7
    code = "approval_invalid"


class WorkflowPaused(AgentVaultError):
    exit_code = 8
    code = "workflow_paused"


class SecretDetected(AgentVaultError):
    exit_code = 1
    code = "secret_detected"


class SandboxUnavailable(AgentVaultError):
    """The requested isolation could not be established.

    This is always fatal: the sandboxed process is never launched in a weaker
    mode as a fallback.
    """

    exit_code = 9
    code = "sandbox_unavailable"


class SandboxViolation(AgentVaultError):
    """Isolation was requested but could not be verified for a completed run."""

    exit_code = 9
    code = "sandbox_violation"
