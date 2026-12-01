"""Tamper-evident, append-only audit log with optional Ed25519 signatures."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any

from ..config import Config
from ..errors import ConfigError, ValidationError
from ..security.secrets import SecretScanner
from ..storage.db import Database
from ..util.canonical import ZERO_DIGEST, canonical_bytes, digest, digest_bytes
from ..util.fs import atomic_write_bytes
from ..util.ids import new_id, validate_actor
from ..util.time import now_iso
from .keys import CRYPTO_AVAILABLE, KeyStore

MAX_PAYLOAD_BYTES = 16 * 1024


@dataclass
class AuditVerification:
    ok: bool
    checked: int
    errors: list[str] = field(default_factory=list)
    first_bad_seq: int | None = None
    signed_events: int = 0
    signatures_valid: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "errors": list(self.errors),
            "first_bad_seq": self.first_bad_seq,
            "signed_events": self.signed_events,
            "signatures_valid": self.signatures_valid,
        }


def event_body(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": event["seq"],
        "id": event["id"],
        "ts": event["ts"],
        "actor": event["actor"],
        "event_type": event["event_type"],
        "resource": event["resource"],
        "outcome": event["outcome"],
        "transaction_id": event["transaction_id"],
        "payload": event["payload"],
        "prev_hash": event["prev_hash"],
    }


class AuditLog:
    def __init__(self, db: Database, config: Config) -> None:
        self.db = db
        self.config = config
        self._scanner: SecretScanner | None = None

    # -- helpers -----------------------------------------------------------
    def scanner(self) -> SecretScanner:
        if self._scanner is None:
            salt = b"agentvault-default-scan-salt"
            try:
                if self.config.salt_path.is_file():
                    salt = self.config.salt_path.read_bytes()
            except OSError:
                pass
            self._scanner = SecretScanner(
                salt=salt, extra_patterns=self.config.secrets.extra_patterns
            )
        return self._scanner

    def _sanitize_payload(self, payload: Any) -> dict[str, Any] | None:
        if payload is None:
            return None
        if not isinstance(payload, dict):
            raise ValidationError("audit payload must be an object")
        encoded = canonical_bytes(payload)
        if len(encoded) > MAX_PAYLOAD_BYTES:
            return {
                "truncated": True,
                "original_bytes": len(encoded),
                "original_digest": digest_bytes(encoded),
            }
        scan = self.scanner().scan(encoded.decode("utf-8", "replace"))
        if scan.findings:
            # Defence in depth: never persist credential material in the audit log.
            return {
                "redacted": True,
                "kinds": scan.kinds(),
                "original_digest": digest_bytes(encoded),
            }
        return payload

    def head(self, conn: sqlite3.Connection | None = None) -> tuple[int, str]:
        if conn is None:
            with self.db.read() as own:
                row = own.execute(
                    "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
        else:
            row = conn.execute(
                "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        if not row:
            return 0, ZERO_DIGEST
        return int(row["seq"]), str(row["hash"])

    # -- append ------------------------------------------------------------
    def append(
        self,
        *,
        actor: str,
        event_type: str,
        resource: str,
        outcome: str = "success",
        payload: dict[str, Any] | None = None,
        transaction_id: str | None = None,
        conn: sqlite3.Connection | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValidationError("audit event_type must be a non-empty string")
        if not isinstance(resource, str) or not resource.strip():
            raise ValidationError("audit resource must be a non-empty string")
        if conn is None:
            with self.db.transaction() as own:
                return self.append(
                    actor=actor,
                    event_type=event_type,
                    resource=resource,
                    outcome=outcome,
                    payload=payload,
                    transaction_id=transaction_id,
                    conn=own,
                    ts=ts,
                )
        return self._append(
            conn,
            actor=actor,
            event_type=event_type,
            resource=resource,
            outcome=outcome,
            payload=payload,
            transaction_id=transaction_id,
            ts=ts,
        )

    def _append(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        event_type: str,
        resource: str,
        outcome: str,
        payload: dict[str, Any] | None,
        transaction_id: str | None,
        ts: str | None,
    ) -> dict[str, Any]:
        sanitized = self._sanitize_payload(payload)
        seq, prev_hash = self.head(conn)
        seq += 1
        event = {
            "seq": seq,
            "id": new_id("evt"),
            "ts": ts or now_iso(),
            "actor": actor,
            "event_type": event_type,
            "resource": resource,
            "outcome": outcome,
            "transaction_id": transaction_id,
            "payload": sanitized if sanitized is not None else {},
            "prev_hash": prev_hash,
        }
        event["hash"] = digest(event_body(event))
        conn.execute(
            """
            INSERT INTO audit_events
                (seq, id, ts, actor, event_type, resource, outcome,
                 transaction_id, payload, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["seq"],
                event["id"],
                event["ts"],
                event["actor"],
                event["event_type"],
                event["resource"],
                event["outcome"],
                event["transaction_id"],
                json.dumps(event["payload"], sort_keys=True, separators=(",", ":")),
                event["prev_hash"],
                event["hash"],
            ),
        )
        if self.config.audit.sign_events or self.config.audit.require_signatures:
            self._sign_seq(conn, seq, event["hash"], required=self.config.audit.require_signatures)
        return event

    def _sign_seq(
        self,
        conn: sqlite3.Connection,
        seq: int,
        event_hash: str,
        *,
        required: bool,
        key_id: str | None = None,
    ) -> None:
        if not CRYPTO_AVAILABLE:
            if required:
                raise ConfigError(
                    "audit.require_signatures is enabled but the crypto extra is not installed"
                )
            return
        store = KeyStore(self.config.resolve_key_dir())
        try:
            resolved, signature = store.sign(event_hash.encode("ascii"), key_id)
        except Exception as exc:
            if required:
                raise ConfigError(f"cannot sign audit event: {exc}") from exc
            return
        conn.execute(
            """
            INSERT OR REPLACE INTO audit_signatures(seq, key_id, signature, alg, signed_at)
            VALUES (?, ?, ?, 'ed25519', ?)
            """,
            (seq, resolved, signature, now_iso()),
        )

    def sign_unsigned(self, *, key_id: str | None = None) -> int:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT e.seq, e.hash FROM audit_events e
                LEFT JOIN audit_signatures s ON s.seq = e.seq
                WHERE s.seq IS NULL ORDER BY e.seq
                """
            ).fetchall()
            for row in rows:
                self._sign_seq(conn, int(row["seq"]), str(row["hash"]), required=True, key_id=key_id)
            return len(rows)

    # -- reads -------------------------------------------------------------
    def events(
        self,
        *,
        limit: int = 100,
        event_type: str | None = None,
        resource: str | None = None,
        workflow_id: str | None = None,
        ascending: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if resource:
            clauses.append("resource = ?")
            params.append(resource)
        if workflow_id:
            clauses.append("resource = ?")
            params.append(f"workflow:{workflow_id}")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order = "ASC" if ascending else "DESC"
        with self.db.read() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_events {where} ORDER BY seq {order} LIMIT ?",
                (*params, max(1, min(int(limit), 10000))),
            ).fetchall()
        result = []
        for row in rows:
            event = dict(row)
            try:
                event["payload"] = json.loads(event["payload"])
            except (TypeError, ValueError):
                event["payload"] = {"corrupt": True}
            result.append(event)
        return result

    def signatures(self) -> dict[int, dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM audit_signatures").fetchall()
        return {int(row["seq"]): dict(row) for row in rows}

    # -- verification ------------------------------------------------------
    def verify(self, *, check_signatures: bool = True) -> AuditVerification:
        with self.db.read() as conn:
            rows = [dict(row) for row in conn.execute("SELECT * FROM audit_events ORDER BY seq")]
        signatures = self.signatures() if check_signatures else {}
        errors: list[str] = []
        first_bad: int | None = None
        prev = ZERO_DIGEST
        signed = 0
        valid_sigs = 0
        require_sig = self.config.audit.require_signatures

        for index, row in enumerate(rows, start=1):
            try:
                payload = json.loads(row["payload"])
            except (TypeError, ValueError):
                errors.append(f"event {row['seq']}: payload is not valid JSON")
                first_bad = first_bad or int(row["seq"])
                continue
            event = {
                "seq": int(row["seq"]),
                "id": row["id"],
                "ts": row["ts"],
                "actor": row["actor"],
                "event_type": row["event_type"],
                "resource": row["resource"],
                "outcome": row["outcome"],
                "transaction_id": row["transaction_id"],
                "payload": payload,
                "prev_hash": row["prev_hash"],
            }
            if int(row["seq"]) != index:
                errors.append(
                    f"event {row['seq']}: sequence gap (expected {index}); rows may have been removed"
                )
                first_bad = first_bad or int(row["seq"])
            if row["prev_hash"] != prev:
                errors.append(f"event {row['seq']}: previous hash mismatch")
                first_bad = first_bad or int(row["seq"])
            recalculated = digest(event_body(event))
            if recalculated != row["hash"]:
                errors.append(f"event {row['seq']}: content hash mismatch (event modified)")
                first_bad = first_bad or int(row["seq"])

            sig = signatures.get(int(row["seq"]))
            if sig:
                signed += 1
                if CRYPTO_AVAILABLE:
                    store = KeyStore(self.config.resolve_key_dir())
                    if store.verify(str(sig["key_id"]), str(row["hash"]).encode("ascii"), str(sig["signature"])):
                        valid_sigs += 1
                    else:
                        errors.append(f"event {row['seq']}: Ed25519 signature is invalid")
                        first_bad = first_bad or int(row["seq"])
                else:
                    errors.append(
                        f"event {row['seq']}: signature present but signature verification is unavailable"
                    )
                    first_bad = first_bad or int(row["seq"])
            elif require_sig:
                errors.append(f"event {row['seq']}: missing required signature")
                first_bad = first_bad or int(row["seq"])
            prev = row["hash"]

        return AuditVerification(
            ok=not errors,
            checked=len(rows),
            errors=errors[:50],
            first_bad_seq=first_bad,
            signed_events=signed,
            signatures_valid=valid_sigs,
        )

    def export_jsonl(self, path: str, *, include_signatures: bool = True) -> int:
        events = self.events(limit=1_000_000, ascending=True)
        signatures = self.signatures() if include_signatures else {}
        lines: list[str] = []
        for event in events:
            if include_signatures and event["seq"] in signatures:
                sig = signatures[event["seq"]]
                event = {
                    **event,
                    "signature": {
                        "alg": sig["alg"],
                        "key_id": sig["key_id"],
                        "signature": sig["signature"],
                        "signed_at": sig["signed_at"],
                    },
                }
            lines.append(json.dumps(event, sort_keys=True, separators=(",", ":")))
        atomic_write_bytes(path, ("\n".join(lines) + ("\n" if lines else "")).encode(), mode=0o600)
        return len(lines)
