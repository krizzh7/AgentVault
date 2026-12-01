"""Deterministic risk classification and authorization policy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..config import Config
from ..errors import AuthorizationRequired
from ..util.ids import actor_kind

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

_CRITICAL_PREFIXES = (
    "shell.",
    "deploy.",
    "infra.",
    "database.drop",
    "db.drop",
)
_HIGH_PREFIXES = (
    "state.",
    "db.migrate",
    "database.migrate",
    "network.transmit",
    "file.write.protected",
    "memory.revoke",
)
_MEDIUM_PREFIXES = (
    "workflow.resume",
    "memory.promote",
    "memory.rollback",
    "approval.",
)

# Operations an agent principal may request without being structurally denied.
AGENT_ALLOWED = {
    "memory.propose",
    "memory.validate",
    "memory.consume",
    "memory.promote",
    "memory.history",
    "state.read",
    "state.compare",
    "audit.read",
    "graph.read",
    "approval.request",
    "workflow.record",
    "workflow.pause",
    "outbound.inspect",
}


@dataclass
class Permission:
    operation: str
    actor: str
    allowed: bool
    requires_approval: bool
    risk: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "actor": self.actor,
            "allowed": self.allowed,
            "requires_approval": self.requires_approval,
            "risk": self.risk,
            "reason": self.reason,
        }


def classify_risk(operation: str, params: dict[str, Any] | None, config: Config) -> str:
    params = params or {}
    override = config.approvals.extra_risk.get(operation)
    if override:
        return override
    if operation == "state.lock" and params.get("protected_changes"):
        return "high"
    if operation == "memory.promote":
        return "high" if params.get("target_trust") == "HUMAN_APPROVED" else "medium"
    if operation in ("state.unlock", "state.rollback", "state.import"):
        return "high"
    if operation.startswith(_CRITICAL_PREFIXES):
        return "critical"
    if operation.startswith(_HIGH_PREFIXES):
        return "high"
    if operation.startswith(_MEDIUM_PREFIXES):
        return "medium"
    if any(token in operation for token in ("secret", "credential", "production")):
        return "high"
    return "low"


def approval_required(
    operation: str,
    risk: str,
    params: dict[str, Any] | None,
    config: Config,
    *,
    actor: str,
) -> bool:
    params = params or {}
    kind = actor_kind(actor)
    # A human acting directly through the CLI is the authorization. The gate
    # exists to stop agents from self-authorizing sensitive operations.
    if kind in ("human", "system"):
        return False
    if operation in config.approvals.extra_risk:
        return True
    if operation.startswith("state."):
        return True
    if operation in ("memory.revoke", "workflow.resume", "network.transmit"):
        return True
    if operation.startswith(("shell.", "deploy.", "infra.", "db.migrate", "database.migrate")):
        return True
    if operation == "memory.promote":
        return True
    return risk in ("high", "critical")


def requires_human_decision(risk: str, config: Config) -> bool:
    return config.approvals.high_risk_requires_human and RISK_ORDER.get(risk, 0) >= RISK_ORDER["high"]


def check_permission(
    operation: str,
    actor: str,
    *,
    config: Config,
    params: dict[str, Any] | None = None,
) -> Permission:
    kind = actor_kind(actor)
    risk = classify_risk(operation, params, config)
    requires = approval_required(operation, risk, params, config, actor=actor)

    if kind == "agent" and operation not in AGENT_ALLOWED:
        return Permission(
            operation,
            actor,
            False,
            requires,
            risk,
            "agents may not perform this operation; a human or system principal is required",
        )
    if operation == "memory.promote":
        target = (params or {}).get("target_trust")
        if kind == "agent" and target == "VERIFIED":
            return Permission(
                operation,
                actor,
                False,
                True,
                risk,
                "agents cannot request VERIFIED status; only the validator or a human may",
            )
        if kind == "agent":
            requires = True
    if operation.startswith("approval.") and kind != "human":
        return Permission(
            operation,
            actor,
            False,
            requires,
            risk,
            "only a human principal may decide approvals",
        )
    return Permission(
        operation,
        actor,
        True,
        requires,
        risk,
        "allowed" if not requires else "allowed subject to an unused, unexpired human approval",
    )


def enforce_operation(
    operation: str,
    actor: str,
    *,
    config: Config,
    params: dict[str, Any] | None = None,
) -> Permission:
    permission = check_permission(operation, actor, config=config, params=params)
    if not permission.allowed:
        raise AuthorizationRequired(
            f"{actor} is not allowed to perform {operation}: {permission.reason}"
        )
    return permission
