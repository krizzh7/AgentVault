"""Human approval gate bound to exact operation, parameters and version."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from ..audit.chain import AuditLog
from ..audit.keys import CRYPTO_AVAILABLE, KeyStore
from ..config import Config
from ..errors import ApprovalInvalid, ConflictError, NotFoundError, ValidationError
from ..storage.db import Database
from ..util.canonical import digest
from ..util.ids import actor_kind, is_human, new_id, validate_actor
from ..util.time import is_expired, iso_after, now_iso, parse_iso
from ..validation.policy import RISK_ORDER, classify_risk, requires_human_decision


def binding_digest(
    *, operation: str, params: dict[str, Any], resource: str, resource_version: int
) -> str:
    return digest(
        {
            "operation": operation,
            "params": params,
            "resource": resource,
            "resource_version": resource_version,
        }
    )


class ApprovalManager:
    def __init__(self, config: Config, db: Database, audit: AuditLog) -> None:
        self.config = config
        self.db = db
        self.audit = audit

    # -- reads -------------------------------------------------------------
    def get(self, approval_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            raise NotFoundError(f"approval not found: {approval_id}")
        record = dict(row)
        record["params"] = json.loads(record["params"])
        return record

    def list(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        self.expire_stale()
        query = "SELECT * FROM approvals"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY requested_at DESC LIMIT ?"
        with self.db.read() as conn:
            rows = conn.execute(query, (*params, max(1, min(limit, 1000)))).fetchall()
        result = []
        for row in rows:
            record = dict(row)
            record["params"] = json.loads(record["params"])
            result.append(record)
        return result

    def find_by_digest(self, params_digest: str, *, statuses: tuple[str, ...] = ("pending",)) -> dict[str, Any] | None:
        placeholders = ",".join("?" for _ in statuses)
        with self.db.read() as conn:
            row = conn.execute(
                f"SELECT * FROM approvals WHERE params_digest = ? AND status IN ({placeholders}) "
                "ORDER BY requested_at DESC LIMIT 1",
                (params_digest, *statuses),
            ).fetchone()
        if not row:
            return None
        record = dict(row)
        record["params"] = json.loads(record["params"])
        return record

    # -- lifecycle ---------------------------------------------------------
    def create(
        self,
        *,
        operation: str,
        params: dict[str, Any],
        resource: str,
        resource_version: int,
        summary: str,
        requested_by: str,
        risk: str | None = None,
        ttl_minutes: float | None = None,
    ) -> dict[str, Any]:
        validate_actor(requested_by)
        if not isinstance(params, dict):
            raise ValidationError("approval params must be an object")
        if not isinstance(resource_version, int) or resource_version < 1:
            raise ValidationError("resource_version must be a positive integer")
        if not summary.strip():
            raise ValidationError("approval summary must not be empty")
        resolved_risk = risk or classify_risk(operation, params, self.config)
        if resolved_risk not in RISK_ORDER:
            raise ValidationError(f"invalid risk classification: {resolved_risk}")
        params_json = json.dumps(params, sort_keys=True, separators=(",", ":"))
        params_digest = binding_digest(
            operation=operation,
            params=params,
            resource=resource,
            resource_version=resource_version,
        )
        existing = self.find_by_digest(params_digest, statuses=("pending", "approved"))
        if existing:
            return existing
        approval_id = new_id("apr")
        now = now_iso()
        ttl = ttl_minutes or self.config.approvals.default_ttl_minutes
        expires_at = iso_after(minutes=ttl)
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO approvals
                    (id, operation, params, params_digest, resource, resource_version,
                     risk, summary, requested_by, requested_at, expires_at, status, meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '{}')
                """,
                (
                    approval_id,
                    operation,
                    params_json,
                    params_digest,
                    resource,
                    resource_version,
                    resolved_risk,
                    summary,
                    requested_by,
                    now,
                    expires_at,
                ),
            )
            self.audit.append(
                conn=conn,
                actor=requested_by,
                event_type="approval.requested",
                resource=f"approval:{approval_id}",
                payload={
                    "operation": operation,
                    "risk": resolved_risk,
                    "resource": resource,
                    "resource_version": resource_version,
                    "params_digest": params_digest,
                    "expires_at": expires_at,
                },
            )
        return self.get(approval_id)

    def approve(self, approval_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        validate_actor(actor)
        if not is_human(actor):
            raise ApprovalInvalid("only a human principal may approve an operation")
        record = self.get(approval_id)
        if record["status"] != "pending":
            raise ApprovalInvalid(
                f"approval {approval_id} is {record['status']}, not pending"
            )
        if is_expired(record["expires_at"]):
            self._set_status(approval_id, "expired", actor, "approval expired before decision")
            raise ApprovalInvalid(f"approval {approval_id} has expired")
        if record["requested_by"] == actor and not self.config.approvals.allow_self_approval:
            raise ApprovalInvalid(
                "self-approval is not allowed; a different human must decide",
                details={"requested_by": record["requested_by"]},
            )
        if requires_human_decision(record["risk"], self.config) and not is_human(actor):
            raise ApprovalInvalid("high-risk operations require a human approver")
        signature = None
        key_id = None
        if self.config.approvals.sign_approvals:
            if not CRYPTO_AVAILABLE:
                raise ApprovalInvalid("approval signing is enabled but the crypto extra is missing")
            store = KeyStore(self.config.resolve_key_dir())
            key_id, signature = store.sign(record["params_digest"].encode("ascii"))
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = 'approved', decided_by = ?, decided_at = ?, reason = ?,
                    signature = ?, signature_key_id = ?
                WHERE id = ? AND status = 'pending'
                """,
                (actor, now_iso(), reason[:1000], signature, key_id, approval_id),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="approval.approved",
                resource=f"approval:{approval_id}",
                payload={
                    "operation": record["operation"],
                    "risk": record["risk"],
                    "params_digest": record["params_digest"],
                    "signed": bool(signature),
                },
            )
        return self.get(approval_id)

    def reject(self, approval_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        validate_actor(actor)
        if not is_human(actor):
            raise ApprovalInvalid("only a human principal may reject an operation")
        record = self.get(approval_id)
        if record["status"] != "pending":
            raise ApprovalInvalid(f"approval {approval_id} is {record['status']}, not pending")
        self._set_status(approval_id, "rejected", actor, reason or "rejected by human")
        with self.db.transaction() as conn:
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="approval.rejected",
                resource=f"approval:{approval_id}",
                payload={"operation": record["operation"], "params_digest": record["params_digest"]},
            )
        return self.get(approval_id)

    def revoke(self, approval_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        validate_actor(actor)
        if not is_human(actor):
            raise ApprovalInvalid("only a human principal may revoke an approval")
        record = self.get(approval_id)
        if record["consumed_at"]:
            raise ApprovalInvalid("an approval that has already been used cannot be revoked")
        if record["status"] not in ("pending", "approved"):
            raise ApprovalInvalid(f"approval {approval_id} is {record['status']}")
        self._set_status(approval_id, "revoked", actor, reason or "revoked")
        with self.db.transaction() as conn:
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="approval.revoked",
                resource=f"approval:{approval_id}",
                payload={"operation": record["operation"], "reason": reason[:500]},
            )
        return self.get(approval_id)

    def expire_stale(self) -> int:
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT id FROM approvals WHERE status IN ('pending', 'approved') AND expires_at <= ?",
                (now_iso(),),
            ).fetchall()
            for row in rows:
                conn.execute(
                    "UPDATE approvals SET status = 'expired', decided_at = ? WHERE id = ?",
                    (now_iso(), row["id"]),
                )
            return len(rows)

    def _set_status(self, approval_id: str, status: str, actor: str, reason: str) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, reason = ? WHERE id = ?",
                (status, actor, now_iso(), reason[:1000], approval_id),
            )

    # -- use ---------------------------------------------------------------
    def verify_for_use(
        self,
        approval_id: str,
        *,
        operation: str,
        params: dict[str, Any],
        resource: str,
        resource_version: int,
    ) -> dict[str, Any]:
        record = self.get(approval_id)
        if record["status"] != "approved":
            raise ApprovalInvalid(
                f"approval {approval_id} is {record['status']}; a human must approve it",
            )
        if is_expired(record["expires_at"]):
            self._set_status(approval_id, "expired", record["decided_by"] or "system:validator", "expired")
            raise ApprovalInvalid(f"approval {approval_id} has expired")
        if record["consumed_at"]:
            raise ApprovalInvalid(f"approval {approval_id} has already been used")
        expected = binding_digest(
            operation=operation, params=params, resource=resource, resource_version=resource_version
        )
        if expected != record["params_digest"]:
            raise ApprovalInvalid(
                "approval is bound to different parameters or a different resource version",
                hint="The operation changed after approval. Request a new approval.",
            )
        if operation != record["operation"]:
            raise ApprovalInvalid("approval operation does not match")
        if record.get("signature"):
            if not CRYPTO_AVAILABLE:
                raise ApprovalInvalid("signed approval cannot be verified without the crypto extra")
            store = KeyStore(self.config.resolve_key_dir())
            if not store.verify(
                str(record["signature_key_id"]),
                str(record["params_digest"]).encode("ascii"),
                str(record["signature"]),
            ):
                raise ApprovalInvalid("approval signature is invalid")
        elif self.config.approvals.sign_approvals:
            raise ApprovalInvalid("approval policy requires a signature but none is present")
        return record

    def consume(self, approval_id: str, *, actor: str) -> None:
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE approvals SET consumed_at = ?, consumed_by = ? "
                "WHERE id = ? AND consumed_at IS NULL AND status = 'approved'",
                (now_iso(), actor, approval_id),
            )
            if cursor.rowcount != 1:
                raise ApprovalInvalid(
                    f"approval {approval_id} could not be consumed (already used or not approved)"
                )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="approval.consumed",
                resource=f"approval:{approval_id}",
                payload={},
            )

    def require_or_create(
        self,
        approval_id: str | None,
        *,
        operation: str,
        params: dict[str, Any],
        resource: str,
        resource_version: int,
        requested_by: str,
        summary: str,
    ) -> dict[str, Any] | None:
        """Verify a supplied approval, or create a pending request and fail closed."""

        from ..errors import AuthorizationRequired

        if approval_id:
            return self.verify_for_use(
                approval_id,
                operation=operation,
                params=params,
                resource=resource,
                resource_version=resource_version,
            )
        params_digest = binding_digest(
            operation=operation,
            params=params,
            resource=resource,
            resource_version=resource_version,
        )
        existing = self.find_by_digest(params_digest, statuses=("pending", "approved"))
        if existing and existing["status"] == "approved":
            return existing
        record = existing or self.create(
            operation=operation,
            params=params,
            resource=resource,
            resource_version=resource_version,
            summary=summary,
            requested_by=requested_by,
        )
        raise AuthorizationRequired(
            f"human approval is required for {operation}",
            approval_id=record["id"],
            hint=(
                f"Review with 'agentvault approval show {record['id']}', then "
                f"'agentvault approval approve {record['id']}' as a human."
            ),
            details={"summary": summary, "risk": record["risk"]},
        )
