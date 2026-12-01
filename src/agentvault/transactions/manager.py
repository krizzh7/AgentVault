"""Two-phase transactional commits with expiry, duplicate protection and atomicity."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any, Callable

from ..audit.chain import AuditLog
from ..config import Config
from ..errors import (
    ApprovalInvalid,
    ConflictError,
    IntegrityError,
    NotFoundError,
    ValidationError,
)
from ..storage.db import Database
from ..util.canonical import digest, digest_bytes, loads_strict
from ..util.ids import actor_kind, new_id, validate_actor
from ..util.time import is_expired, iso_after, now_iso

KIND_RE = re.compile(r"^[a-z][a-z0-9_.]{2,60}$")
ACTIVE_STATUSES = ("proposed", "validated", "authorized")
TERMINAL_STATUSES = ("committed", "rejected", "cancelled", "expired", "failed")
DEFAULT_TTL_MINUTES = 24 * 60


class TransactionEngine:
    def __init__(self, config: Config, db: Database, audit: AuditLog) -> None:
        self.config = config
        self.db = db
        self.audit = audit

    # -- helpers -----------------------------------------------------------
    def current_state_version(self) -> int:
        path = self.config.state_path
        if not path.is_file():
            raise IntegrityError("state.lock.json is missing; cannot bind a transaction")
        try:
            doc = loads_strict(path.read_text(encoding="utf-8"))
            version = doc["state_version"]
            if not isinstance(version, int) or isinstance(version, bool) or version < 1:
                raise ValueError("invalid state_version")
            return version
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise IntegrityError(f"cannot read a trustworthy state version: {exc}") from exc

    def get(self, transaction_id: str) -> dict[str, Any]:
        self.expire_stale()
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM transactions WHERE id = ?", (transaction_id,)
            ).fetchone()
        if not row:
            raise NotFoundError(f"transaction not found: {transaction_id}")
        return self._decode(dict(row))

    def list(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        self.expire_stale()
        query = "SELECT * FROM transactions"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY created_at DESC LIMIT ?"
        with self.db.read() as conn:
            rows = conn.execute(query, (*params, max(1, min(limit, 1000)))).fetchall()
        return [self._decode(dict(row)) for row in rows]

    @staticmethod
    def _decode(row: dict[str, Any]) -> dict[str, Any]:
        for key in ("payload", "checks", "result"):
            try:
                row[key] = json.loads(row[key]) if row[key] else None
            except (TypeError, ValueError):
                row[key] = {"corrupt": True}
        return row

    def _expire(self, conn: sqlite3.Connection, transaction_id: str) -> None:
        conn.execute(
            "UPDATE transactions SET status = 'expired', updated_at = ?, error = ? "
            "WHERE id = ? AND status IN ('proposed','validated','authorized')",
            (now_iso(), "transaction expired before commit", transaction_id),
        )

    def expire_stale(self) -> int:
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE transactions SET status = 'expired', updated_at = ?, "
                "error = 'transaction expired' "
                "WHERE status IN ('proposed','validated','authorized') AND expires_at <= ?",
                (now_iso(), now_iso()),
            )
            return cursor.rowcount

    # -- phase 1: propose --------------------------------------------------
    def propose(
        self,
        *,
        kind: str,
        payload: dict[str, Any],
        requested_by: str,
        ttl_minutes: float | None = None,
        workflow_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(requested_by)
        if not KIND_RE.fullmatch(kind or ""):
            raise ValidationError(f"invalid transaction kind: {kind!r}")
        if workflow_id is not None and not str(workflow_id).startswith("wf_"):
            raise ValidationError("workflow_id must start with wf_")
        if not isinstance(payload, dict):
            raise ValidationError("transaction payload must be an object")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 1024 * 1024:
            raise ValidationError("transaction payload exceeds 1 MiB")
        payload_digest = digest_bytes(encoded.encode("utf-8"))
        fingerprint = digest({"kind": kind, "payload": payload})
        state_version = self.current_state_version()
        transaction_id = new_id("tx")
        now = now_iso()
        expires_at = iso_after(minutes=ttl_minutes or DEFAULT_TTL_MINUTES)
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO transactions
                        (id, kind, status, state_version, workflow_id, payload, payload_digest,
                         fingerprint, requested_by, created_at, updated_at, expires_at)
                    VALUES (?, ?, 'proposed', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        transaction_id,
                        kind,
                        state_version,
                        workflow_id,
                        encoded,
                        payload_digest,
                        fingerprint,
                        requested_by,
                        now,
                        now,
                        expires_at,
                    ),
                )
                self.audit.append(
                    conn=conn,
                    actor=requested_by,
                    event_type="transaction.proposed",
                    resource=f"transaction:{transaction_id}",
                    transaction_id=transaction_id,
                    payload={
                        "kind": kind,
                        "payload_digest": payload_digest,
                        "state_version": state_version,
                        "workflow_id": workflow_id,
                        "expires_at": expires_at,
                    },
                )
        except sqlite3.IntegrityError as exc:
            existing = self._find_active_fingerprint(fingerprint)
            raise ConflictError(
                "an identical transaction is already active",
                details={"transaction_id": existing["id"] if existing else None},
            ) from exc
        return self.get(transaction_id)

    def _find_active_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        placeholders = ",".join("?" for _ in ACTIVE_STATUSES)
        with self.db.read() as conn:
            row = conn.execute(
                f"SELECT * FROM transactions WHERE fingerprint = ? AND status IN ({placeholders})",
                (fingerprint, *ACTIVE_STATUSES),
            ).fetchone()
        return self._decode(dict(row)) if row else None

    # -- phase 2: validate -------------------------------------------------
    def validate(
        self,
        transaction_id: str,
        *,
        actor: str,
        checks: list[dict[str, Any]],
        ok: bool,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        self.get(transaction_id)
        now = now_iso()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT status, expires_at FROM transactions WHERE id = ?", (transaction_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"transaction not found: {transaction_id}")
            if row["status"] not in ("proposed", "validated"):
                raise ConflictError(f"transaction {transaction_id} is {row['status']}, not validatable")
            if is_expired(row["expires_at"]):
                self._expire(conn, transaction_id)
                raise ConflictError(f"transaction {transaction_id} has expired")
            conn.execute(
                "UPDATE transactions SET status = ?, checks = ?, updated_at = ?, error = ? WHERE id = ?",
                (
                    "validated" if ok else "proposed",
                    json.dumps(checks, sort_keys=True),
                    now,
                    None if ok else "validation found blocking issues",
                    transaction_id,
                ),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="transaction.validated",
                resource=f"transaction:{transaction_id}",
                outcome="success" if ok else "failure",
                transaction_id=transaction_id,
                payload={
                    "ok": ok,
                    "checks": len(checks),
                    "blocking": [
                        check.get("name") for check in checks if check.get("blocking") and not check.get("ok")
                    ][:20],
                    **({"metadata": metadata} if metadata else {}),
                },
            )
        return self.get(transaction_id)

    # -- phase 3: authorize ------------------------------------------------
    def authorize(self, transaction_id: str, *, approval_id: str | None) -> dict[str, Any]:
        record = self.get(transaction_id)
        if record["status"] != "validated":
            raise ConflictError(f"transaction {transaction_id} is {record['status']}, not validated")
        if approval_id:
            with self.db.read() as conn:
                row = conn.execute(
                    "SELECT status, expires_at, consumed_at FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            if not row:
                raise NotFoundError(f"approval not found: {approval_id}")
            if row["status"] != "approved" or row["consumed_at"] or is_expired(row["expires_at"]):
                raise ApprovalInvalid(
                    f"approval {approval_id} is not an unused, unexpired approved decision"
                )
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE transactions SET status = 'authorized', approval_id = ?, updated_at = ? WHERE id = ?",
                (approval_id, now_iso(), transaction_id),
            )
            self.audit.append(
                conn=conn,
                actor=record["requested_by"],
                event_type="transaction.authorized",
                resource=f"transaction:{transaction_id}",
                transaction_id=transaction_id,
                payload={"approval_id": approval_id},
            )
        return self.get(transaction_id)

    # -- phase 4: commit ---------------------------------------------------
    def commit(
        self,
        transaction_id: str,
        *,
        actor: str,
        apply: Callable[[sqlite3.Connection, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        validate_actor(actor)
        record = self.get(transaction_id)
        if actor_kind(actor) == "agent" and actor != record["requested_by"]:
            raise ValidationError("an agent may only commit its own transaction")
        if record["status"] not in ("validated", "authorized"):
            raise ConflictError(
                f"transaction {transaction_id} is {record['status']}; validate it before committing"
            )
        if is_expired(record["expires_at"]):
            self.expire_stale()
            raise ConflictError(f"transaction {transaction_id} has expired")
        current_version = self.current_state_version()
        if current_version != record["state_version"]:
            raise ConflictError(
                "state changed since the transaction was proposed",
                details={
                    "proposed_at_state_version": record["state_version"],
                    "current_state_version": current_version,
                },
                hint="Re-propose the change against the current state.",
            )
        try:
            with self.db.transaction() as conn:
                row = conn.execute(
                    "SELECT status, expires_at FROM transactions WHERE id = ?", (transaction_id,)
                ).fetchone()
                if not row or row["status"] not in ("validated", "authorized"):
                    raise ConflictError("transaction is no longer committable")
                if is_expired(row["expires_at"]):
                    self._expire(conn, transaction_id)
                    raise ConflictError(f"transaction {transaction_id} has expired")
                result = apply(conn, record)
                conn.execute(
                    "UPDATE transactions SET status = 'committed', updated_at = ?, committed_at = ?, "
                    "result = ?, error = NULL WHERE id = ?",
                    (
                        now_iso(),
                        now_iso(),
                        json.dumps(result, sort_keys=True),
                        transaction_id,
                    ),
                )
                self.audit.append(
                    conn=conn,
                    actor=actor,
                    event_type="transaction.committed",
                    resource=f"transaction:{transaction_id}",
                    transaction_id=transaction_id,
                    payload={"kind": record["kind"], "result_digest": digest(result)},
                )
            committed = self.get(transaction_id)
            committed["applied"] = result
            return committed
        except (ConflictError, ValidationError, ApprovalInvalid, NotFoundError):
            raise
        except sqlite3.Error as exc:
            raise IntegrityError(f"transaction failed and was rolled back: {exc}") from exc
        except Exception as exc:
            # Security decision: an unexpected apply failure leaves no partial
            # trusted state; mark the transaction failed for a clear audit trail.
            try:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE transactions SET status = 'failed', updated_at = ?, error = ? WHERE id = ?",
                        (now_iso(), f"{type(exc).__name__}: {exc}"[:500], transaction_id),
                    )
                    self.audit.append(
                        conn=conn,
                        actor=actor,
                        event_type="transaction.failed",
                        resource=f"transaction:{transaction_id}",
                        outcome="failure",
                        transaction_id=transaction_id,
                        payload={"error_type": type(exc).__name__},
                    )
            except sqlite3.Error:
                pass
            raise

    def reject(self, transaction_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        return self._terminate(transaction_id, actor=actor, status="rejected", reason=reason)

    def cancel(self, transaction_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        return self._terminate(transaction_id, actor=actor, status="cancelled", reason=reason)

    def _terminate(self, transaction_id: str, *, actor: str, status: str, reason: str) -> dict[str, Any]:
        validate_actor(actor)
        record = self.get(transaction_id)
        if record["status"] not in ACTIVE_STATUSES:
            raise ConflictError(f"transaction {transaction_id} is already {record['status']}")
        if actor_kind(actor) == "agent" and actor != record["requested_by"]:
            raise ValidationError("an agent may only cancel its own transaction")
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE transactions SET status = ?, updated_at = ?, error = ? WHERE id = ?",
                (status, now_iso(), reason[:500], transaction_id),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type=f"transaction.{status}",
                resource=f"transaction:{transaction_id}",
                transaction_id=transaction_id,
                payload={"reason": reason[:500]},
            )
        return self.get(transaction_id)
