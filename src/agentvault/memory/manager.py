"""Memory firewall: propose, validate, promote, revoke, roll back, consume."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Iterable

from ..approvals.manager import ApprovalManager
from ..audit.chain import AuditLog
from ..config import Config
from ..errors import (
    AuthorizationRequired,
    ConflictError,
    NotFoundError,
    SecretDetected,
    ValidationError,
)
from ..graph.store import GraphEngine, add_edge, ensure_node, record_consumption, record_memory_created
from ..security.secrets import SecretScanner
from ..storage.db import Database
from ..transactions.manager import TransactionEngine
from ..util.canonical import content_digest, digest
from ..util.ids import actor_kind, is_agent, new_id, validate_actor, validate_id
from ..util.time import now_iso
from ..validation.evidence import EvidenceVerifier, normalise_evidence
from ..validation.policy import check_permission

TRUST_LEVELS = (
    "UNTRUSTED",
    "PENDING_VERIFICATION",
    "VERIFIED",
    "HUMAN_APPROVED",
    "REJECTED",
    "REVOKED",
)
TRUSTED_LEVELS = ("VERIFIED", "HUMAN_APPROVED")
SOURCE_KINDS = {"agent", "human", "document", "url", "system"}


def _decode(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class MemoryManager:
    def __init__(
        self,
        config: Config,
        db: Database,
        audit: AuditLog,
        approvals: ApprovalManager,
        transactions: TransactionEngine,
    ) -> None:
        self.config = config
        self.db = db
        self.audit = audit
        self.approvals = approvals
        self.transactions = transactions
        self.graph = GraphEngine(db)
        salt = b"agentvault-default-scan-salt"
        try:
            if config.salt_path.is_file():
                salt = config.salt_path.read_bytes()
        except OSError:
            pass
        self.scanner = SecretScanner(salt=salt, extra_patterns=config.secrets.extra_patterns)
        self.verifier = EvidenceVerifier(config)

    # -- normalisation -----------------------------------------------------
    def _normalise_source(self, source: Any, actor: str) -> dict[str, Any]:
        if source is None:
            return {"kind": actor_kind(actor), "ref": actor, "note": None}
        if not isinstance(source, dict):
            raise ValidationError("source must be an object")
        kind = source.get("kind")
        ref = source.get("ref")
        note = source.get("note")
        if kind not in SOURCE_KINDS:
            raise ValidationError(f"source.kind must be one of {sorted(SOURCE_KINDS)}")
        if not isinstance(ref, str) or not ref.strip() or len(ref) > 2048:
            raise ValidationError("source.ref must be a non-empty string of at most 2048 characters")
        if note is not None and (not isinstance(note, str) or len(note) > 500):
            raise ValidationError("source.note must be at most 500 characters")
        return {"kind": kind, "ref": ref.strip(), "note": note}

    def _normalise_parents(self, raw: Any) -> list[str]:
        if raw is None:
            return []
        if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
            raise ValidationError("parent_refs must be an array of memory ids")
        if len(raw) > self.config.memory.max_parent_refs:
            raise ValidationError(
                f"at most {self.config.memory.max_parent_refs} parent references are allowed"
            )
        parents: list[str] = []
        for item in raw:
            validate_id(item, prefix="mem", field="parent_refs")
            if item not in parents:
                parents.append(item)
        return parents

    def _prepare_content(self, content: Any) -> dict[str, Any]:
        if not isinstance(content, str):
            raise ValidationError("content must be a string")
        if "\x00" in content:
            raise ValidationError("content contains a NUL byte")
        if not content.strip():
            raise ValidationError("content must not be empty")
        encoded = content.encode("utf-8")
        if len(encoded) > self.config.memory.max_content_bytes:
            raise ValidationError(
                f"content exceeds {self.config.memory.max_content_bytes} bytes"
            )
        scan = self.scanner.scan(content)
        mode = self.config.secrets.mode
        working = content
        quarantined = False
        reason = None
        pii = scan.has_pii
        if scan.has_secret:
            if mode == "block":
                raise SecretDetected(
                    "memory content contains credential material and was rejected",
                    details={"kinds": scan.kinds()},
                    hint="Remove the secret and re-submit. The value was not stored or logged.",
                )
            working = scan.redacted_text
            quarantined = True
            reason = "credential material detected; content redacted and quarantined"
        elif scan.has_pii:
            if self.config.secrets.pii_action == "block":
                raise SecretDetected(
                    "memory content contains suspected PII and policy blocks it",
                    details={"kinds": scan.kinds()},
                )
            if self.config.secrets.pii_action in ("quarantine", "redact"):
                working = scan.redacted_text
            if self.config.secrets.pii_action != "allow":
                quarantined = self.config.secrets.pii_action == "quarantine"
                reason = "suspected PII detected; content redacted" if working != content else None
        return {
            "content": working,
            "content_hash": content_digest(working),
            "quarantined": quarantined,
            "quarantine_reason": reason,
            "pii": pii,
            "redaction": {
                "had_findings": scan.has_findings,
                "had_secret": scan.has_secret,
                "had_pii": scan.has_pii,
                "kinds": scan.kinds(),
                "redacted": working != content,
                "highest_severity": scan.highest_severity,
            },
        }

    # -- proposal ----------------------------------------------------------
    def propose(
        self,
        *,
        actor: str,
        content: str,
        subject: str | None = None,
        evidence: Any = None,
        source: Any = None,
        parent_refs: Any = None,
        workflow_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        prepared = self._prepare_content(content)
        if subject is None:
            first_line = prepared["content"].strip().splitlines()[0]
            subject = first_line[:80]
        if not isinstance(subject, str) or len(subject.strip()) < 3 or len(subject) > 120:
            raise ValidationError("subject must be 3-120 characters")
        evidence_items = normalise_evidence(
            evidence, max_items=self.config.memory.max_evidence_items
        )
        parents = self._normalise_parents(parent_refs)
        source_obj = self._normalise_source(source, actor)

        # Parent provenance is checked at proposal time; a missing or revoked
        # parent is a hard fail, never a warning.
        if parents:
            with self.db.read() as conn:
                rows = conn.execute(
                    f"SELECT id, trust FROM memories WHERE id IN ({','.join('?' for _ in parents)})",
                    tuple(parents),
                ).fetchall()
            found = {row["id"]: row["trust"] for row in rows}
            missing = [item for item in parents if item not in found]
            if missing:
                raise ValidationError(
                    "parent memory does not exist", details={"missing": missing}
                )
            revoked = [item for item in parents if found[item] == "REVOKED"]
            if revoked:
                raise ValidationError(
                    "cannot derive memory from revoked parents",
                    details={"revoked": revoked},
                )

        memory_id = new_id("mem")
        payload = {
            "memory_id": memory_id,
            "content": prepared["content"],
            "content_hash": prepared["content_hash"],
            "subject": subject.strip(),
            "evidence": evidence_items,
            "source": source_obj,
            "parent_refs": parents,
            "quarantined": prepared["quarantined"],
            "quarantine_reason": prepared["quarantine_reason"],
            "pii": prepared["pii"],
            "redaction": prepared["redaction"],
            "proposed_at": now_iso(),
        }
        transaction = self.transactions.propose(
            kind="memory.create",
            payload=payload,
            requested_by=actor,
            workflow_id=workflow_id,
        )
        self.audit.append(
            actor=actor,
            event_type="memory.proposal_created",
            resource=f"transaction:{transaction['id']}",
            transaction_id=transaction["id"],
            payload={
                "memory_id": memory_id,
                "content_hash": prepared["content_hash"],
                "evidence_items": len(evidence_items),
                "quarantined": prepared["quarantined"],
                "redaction_kinds": prepared["redaction"]["kinds"],
            },
        )
        return {
            "transaction_id": transaction["id"],
            "memory_id": memory_id,
            "status": transaction["status"],
            "quarantined": prepared["quarantined"],
            "redaction": prepared["redaction"],
            "expires_at": transaction["expires_at"],
            "next": f"agentvault memory validate {transaction['id']}",
        }

    # -- evaluation --------------------------------------------------------
    def _evaluate(self, payload: dict[str, Any], *, offline: bool = False) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        blockers: list[str] = []

        def check(name: str, ok: bool, detail: str, *, blocking: bool = True) -> None:
            checks.append({"name": name, "ok": bool(ok), "detail": detail, "blocking": blocking})
            if blocking and not ok:
                blockers.append(name)

        content = payload.get("content", "")
        subject = payload.get("subject", "")
        memory_id = payload.get("memory_id", "")
        evidence = payload.get("evidence", [])
        parents = payload.get("parent_refs", [])
        content_hash = content_digest(content) if isinstance(content, str) else ""

        check(
            "schema",
            isinstance(content, str)
            and bool(content.strip())
            and len(content.encode("utf-8")) <= self.config.memory.max_content_bytes
            and isinstance(subject, str)
            and 3 <= len(subject) <= 120
            and content_hash == payload.get("content_hash"),
            "content, subject and declared content hash are consistent",
        )

        redaction = payload.get("redaction") or {}
        check(
            "secrets",
            not redaction.get("had_secret", False),
            "content contains redacted credential material; a human must replace it",
        )
        if redaction.get("had_pii"):
            checks.append(
                {
                    "name": "pii",
                    "ok": False,
                    "detail": "content contained suspected PII and was redacted or quarantined",
                    "blocking": False,
                }
            )

        provenance_ok = bool(payload.get("source", {}).get("kind")) and bool(memory_id.startswith("mem_"))
        if parents:
            with self.db.read() as conn:
                rows = conn.execute(
                    f"SELECT id, trust FROM memories WHERE id IN ({','.join('?' for _ in parents)})",
                    tuple(parents),
                ).fetchall()
            found = {row["id"]: row["trust"] for row in rows}
            missing = [item for item in parents if item not in found]
            revoked = [item for item in parents if found.get(item) == "REVOKED"]
            provenance_ok = provenance_ok and not missing and not revoked
            detail = (
                "all parent memories exist and are not revoked"
                if provenance_ok
                else f"parent problems: missing={missing} revoked={revoked}"
            )
        else:
            detail = "no parent references"
        check("provenance", provenance_ok, detail)

        duplicate = None
        with self.db.read() as conn:
            duplicate = conn.execute(
                """
                SELECT id FROM memories
                WHERE content_hash = ? AND id != ? AND trust NOT IN ('REJECTED','REVOKED')
                LIMIT 1
                """,
                (content_hash, memory_id),
            ).fetchone()
        check(
            "duplicate",
            duplicate is None,
            "no active memory has the same content hash"
            if duplicate is None
            else f"duplicate of {duplicate['id']}",
        )

        conflicts: list[str] = []
        with self.db.read() as conn:
            rows = conn.execute(
                """
                SELECT id, content_hash FROM memories
                WHERE subject = ? AND id != ? AND content_hash != ?
                  AND trust NOT IN ('REJECTED','REVOKED')
                """,
                (subject, memory_id, content_hash),
            ).fetchall()
            conflicts = [row["id"] for row in rows]
        check(
            "conflict",
            not conflicts or not self.config.memory.conflict_blocks_promotion,
            "no conflicting memory with the same subject"
            if not conflicts
            else f"same subject but different content: {conflicts[:5]}",
        )

        if offline:
            report = EvidenceVerifier(self.config, offline=True).verify(evidence)
        else:
            report = self.verifier.verify(evidence)
        evidence_present = bool(evidence)
        if self.config.memory.require_evidence_for_verification:
            check(
                "evidence_present",
                evidence_present,
                "evidence references are present" if evidence_present else "no evidence supplied",
                blocking=False,
            )
        else:
            checks.append(
                {
                    "name": "evidence_present",
                    "ok": True,
                    "detail": "evidence not required by policy",
                    "blocking": False,
                }
            )
        declared_allowed = (
            self.config.memory.allow_declared_evidence_for_verification
            and evidence_present
            and report.all_hash_backed_or_declared
        )
        verified_ok = report.fully_verified or declared_allowed
        if not self.config.memory.require_evidence_for_verification:
            verified_ok = True
        checks.append(
            {
                "name": "evidence_verified",
                "ok": verified_ok,
                "detail": (
                    "all evidence is hash-verified"
                    if report.fully_verified
                    else "declared evidence accepted by policy"
                    if declared_allowed
                    else f"{report.verified_count}/{len(report.checks)} evidence items verified"
                ),
                "blocking": False,
            }
        )
        human_ok = not self.config.memory.require_evidence_for_verification or evidence_present

        eligible_pending = not blockers
        if self.config.memory.require_evidence_for_verification:
            eligible_verified = (
                eligible_pending and verified_ok and report.all_hash_backed_or_declared
            )
        else:
            eligible_verified = eligible_pending
        eligible_human = eligible_pending and human_ok

        result = {
            "version": 1,
            "validated_at": now_iso(),
            "checks": checks,
            "blocking": blockers,
            "ok": not blockers,
            "evidence": report.to_dict(),
            "eligible_for": {
                "pending_verification": eligible_pending,
                "verified": eligible_verified,
                "human_approved": eligible_human,
            },
            "policy": {
                "require_evidence_for_verification": self.config.memory.require_evidence_for_verification,
                "allow_declared_evidence_for_verification": self.config.memory.allow_declared_evidence_for_verification,
                "conflict_blocks_promotion": self.config.memory.conflict_blocks_promotion,
            },
        }
        return result

    # -- transaction validation / commit -----------------------------------
    def revalidate_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Re-run deterministic validation offline for safe replay."""

        return self._evaluate(payload, offline=True)

    def validate(self, identifier: str, *, actor: str) -> dict[str, Any]:
        validate_actor(actor)
        if identifier.startswith("tx_"):
            transaction = self.transactions.get(identifier)
            if transaction["kind"] != "memory.create":
                raise ValidationError("only memory.create transactions can be validated here")
            evaluation = self._evaluate(transaction["payload"])
            updated = self.transactions.validate(
                identifier,
                actor=actor,
                checks=evaluation["checks"],
                ok=evaluation["ok"],
                metadata={
                    "memory_id": transaction["payload"]["memory_id"],
                    "eligible_for": evaluation["eligible_for"],
                },
            )
            return {"transaction": updated, "validation": evaluation}
        if identifier.startswith("mem_"):
            return self.validate_memory(identifier, actor=actor)
        raise ValidationError("identifier must be a transaction (tx_) or memory (mem_) id")

    def _payload_from_memory(self, memory: dict[str, Any]) -> dict[str, Any]:
        checks = (memory.get("validation") or {}).get("checks") or []
        secrets_check = next((c for c in checks if c.get("name") == "secrets"), None)
        pii_check = next((c for c in checks if c.get("name") == "pii"), None)
        return {
            "memory_id": memory["id"],
            "content": memory["content"],
            "content_hash": memory["content_hash"],
            "subject": memory["subject"],
            "evidence": memory["evidence"],
            "source": memory["source"],
            "parent_refs": memory["parent_refs"],
            "redaction": {
                "had_secret": bool(secrets_check and not secrets_check.get("ok")),
                "had_pii": bool(pii_check and not pii_check.get("ok")),
            },
        }

    def validate_memory(self, memory_id: str, *, actor: str) -> dict[str, Any]:
        validate_actor(actor)
        memory = self.get(memory_id)
        payload = self._payload_from_memory(memory)
        evaluation = self._evaluate(payload)
        changed = False
        if (
            memory["trust"] == "UNTRUSTED"
            and not memory["quarantined"]
            and evaluation["eligible_for"]["pending_verification"]
        ):
            self._transition(
                memory_id,
                new_trust="PENDING_VERIFICATION",
                actor=actor,
                reason="validation passed structural checks",
                validation=evaluation,
            )
            changed = True
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO memory_validations(memory_id, memory_version, ts, actor, result) "
                "VALUES (?, ?, ?, ?, ?)",
                (memory_id, memory["version"], now_iso(), actor, json.dumps(evaluation, sort_keys=True)),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="memory.validated",
                resource=f"memory:{memory_id}",
                payload={
                    "ok": evaluation["ok"],
                    "blocking": evaluation["blocking"],
                    "trust_changed": changed,
                },
            )
        refreshed = self.get(memory_id)
        return {"memory": refreshed, "validation": evaluation}

    def commit(self, transaction_id: str, *, actor: str) -> dict[str, Any]:
        transaction = self.transactions.get(transaction_id)
        if transaction["kind"] != "memory.create":
            raise ValidationError("only memory.create transactions can be committed here")
        if transaction["status"] != "validated":
            raise ConflictError(
                f"transaction {transaction_id} is {transaction['status']}; run memory validate first"
            )
        payload = transaction["payload"]
        evaluation = self._evaluate(payload)
        if not evaluation["ok"]:
            raise ConflictError(
                "memory failed re-validation at commit time",
                details={"blocking": evaluation["blocking"]},
            )
        trust = (
            "PENDING_VERIFICATION"
            if evaluation["eligible_for"]["pending_verification"] and payload.get("evidence")
            else "UNTRUSTED"
        )

        def apply(conn: sqlite3.Connection, tx: dict[str, Any]) -> dict[str, Any]:
            existing = conn.execute(
                "SELECT id FROM memories WHERE content_hash = ? AND trust NOT IN ('REJECTED','REVOKED')",
                (payload["content_hash"],),
            ).fetchone()
            if existing:
                raise ConflictError(f"duplicate memory content: {existing['id']}")
            now = now_iso()
            conn.execute(
                """
                INSERT INTO memories
                    (id, subject, created_by, created_at, updated_at, current_version,
                     trust, quarantined, quarantine_reason, content_hash, approval_status, pii, meta)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 'none', ?, '{}')
                """,
                (
                    payload["memory_id"],
                    payload["subject"],
                    tx["requested_by"],
                    payload["proposed_at"],
                    now,
                    trust,
                    1 if payload.get("quarantined") else 0,
                    payload.get("quarantine_reason"),
                    payload["content_hash"],
                    1 if payload.get("pii") else 0,
                ),
            )
            conn.execute(
                """
                INSERT INTO memory_versions
                    (memory_id, version, content, content_hash, trust, actor, reason,
                     evidence, source, validation, approval_id, parent_refs, quarantined, created_at)
                VALUES (?, 1, ?, ?, ?, ?, 'created', ?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    payload["memory_id"],
                    payload["content"],
                    payload["content_hash"],
                    trust,
                    tx["requested_by"],
                    json.dumps(payload.get("evidence", [])),
                    json.dumps(payload.get("source", {}), sort_keys=True),
                    json.dumps(evaluation, sort_keys=True),
                    json.dumps(payload.get("parent_refs", [])),
                    1 if payload.get("quarantined") else 0,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO memory_validations(memory_id, memory_version, ts, actor, result) "
                "VALUES (?, 1, ?, ?, ?)",
                (payload["memory_id"], now, tx["requested_by"], json.dumps(evaluation, sort_keys=True)),
            )
            record_memory_created(
                conn,
                memory_id=payload["memory_id"],
                subject=payload["subject"],
                actor=tx["requested_by"],
                parent_refs=payload.get("parent_refs", []),
                content_hash=payload["content_hash"],
            )
            self.audit.append(
                conn=conn,
                actor=tx["requested_by"],
                event_type="memory.committed",
                resource=f"memory:{payload['memory_id']}",
                transaction_id=transaction_id,
                payload={
                    "trust": trust,
                    "content_hash": payload["content_hash"],
                    "quarantined": bool(payload.get("quarantined")),
                    "evidence_items": len(payload.get("evidence", [])),
                },
            )
            return {"memory_id": payload["memory_id"], "trust": trust}

        committed = self.transactions.commit(transaction_id, actor=actor, apply=apply)
        return {
            "transaction_id": transaction_id,
            "memory": self.get(payload["memory_id"]),
            "applied": committed.get("applied"),
        }

    # -- transitions -------------------------------------------------------
    def _transition(
        self,
        memory_id: str,
        *,
        new_trust: str,
        actor: str,
        reason: str,
        validation: dict[str, Any] | None = None,
        approval_id: str | None = None,
        quarantined: bool | None = None,
        content_override: str | None = None,
        parent_refs_override: list[str] | None = None,
        source_override: dict[str, Any] | None = None,
        evidence_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if new_trust not in TRUST_LEVELS:
            raise ValidationError(f"invalid trust level: {new_trust}")
        current = self.get(memory_id)
        content = content_override if content_override is not None else current["content"]
        content_hash = content_digest(content)
        version = current["version"] + 1
        quarantined_flag = (
            bool(current["quarantined"]) if quarantined is None else quarantined
        )
        now = now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO memory_versions
                    (memory_id, version, content, content_hash, trust, actor, reason,
                     evidence, source, validation, approval_id, parent_refs, quarantined, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory_id,
                    version,
                    content,
                    content_hash,
                    new_trust,
                    actor,
                    reason[:1000],
                    json.dumps(evidence_override if evidence_override is not None else current["evidence"]),
                    json.dumps(source_override if source_override is not None else current["source"], sort_keys=True),
                    json.dumps(validation or current.get("validation") or {}, sort_keys=True),
                    approval_id,
                    json.dumps(parent_refs_override if parent_refs_override is not None else current["parent_refs"]),
                    1 if quarantined_flag else 0,
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE memories SET current_version = ?, updated_at = ?, trust = ?,
                    quarantined = ?, quarantine_reason = ?, approval_status = ?,
                    needs_revalidation = CASE WHEN ? = 'REVOKED' THEN needs_revalidation ELSE 0 END
                WHERE id = ?
                """,
                (
                    version,
                    now,
                    new_trust,
                    1 if quarantined_flag else 0,
                    current["quarantine_reason"] if quarantined_flag else None,
                    "approved"
                    if new_trust == "HUMAN_APPROVED"
                    else ("rejected" if new_trust in ("REJECTED", "REVOKED") else "none"),
                    new_trust,
                    memory_id,
                ),
            )
            ensure_node(
                conn,
                memory_id,
                kind="memory",
                label=current["subject"],
                meta={"trust": new_trust, "content_hash": content_hash},
            )
            if approval_id:
                ensure_node(conn, approval_id, kind="approval", label=f"approval {approval_id}")
                add_edge(conn, memory_id, approval_id, "approved_by")
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type=f"memory.{new_trust.lower()}",
                resource=f"memory:{memory_id}",
                transaction_id=None,
                payload={
                    "version": version,
                    "reason": reason[:500],
                    "approval_id": approval_id,
                    "content_hash": content_hash,
                },
            )
        return self.get(memory_id)

    def promote(
        self,
        memory_id: str,
        *,
        target: str,
        actor: str,
        approval_id: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        validate_actor(actor)
        if target not in ("VERIFIED", "HUMAN_APPROVED"):
            raise ValidationError("target must be VERIFIED or HUMAN_APPROVED")
        memory = self.get(memory_id)
        if memory["quarantined"]:
            raise ConflictError("quarantined memory cannot be promoted")
        if memory["trust"] in ("REVOKED", "REJECTED"):
            raise ConflictError(f"{memory['trust']} memory cannot be promoted")
        if memory["trust"] == target:
            raise ConflictError(f"memory is already {target}")
        if target == "VERIFIED" and memory["trust"] == "HUMAN_APPROVED":
            raise ConflictError("human-approved memory is already trusted")

        params = {
            "memory_id": memory_id,
            "content_hash": memory["content_hash"],
            "target_trust": target,
        }
        permission = check_permission("memory.promote", actor, config=self.config, params=params)
        if not permission.allowed:
            raise AuthorizationRequired(permission.reason)
        validation = self._evaluate(self._payload_from_memory(memory))
        if not validation["ok"]:
            raise ConflictError(
                "memory has blocking validation issues",
                details={"blocking": validation["blocking"]},
            )
        if target == "HUMAN_APPROVED" and actor_kind(actor) == "system" and not approval:
            raise AuthorizationRequired(
                "HUMAN_APPROVED requires a human decision; system principals cannot self-certify"
            )
        if target == "VERIFIED" and not validation["eligible_for"]["verified"]:
            raise AuthorizationRequired(
                "memory cannot be VERIFIED without hash-backed evidence",
                hint=(
                    "Fetch and verify the evidence, or use HUMAN_APPROVED with a human decision. "
                    "Offline operation cannot cryptographically verify an external claim."
                ),
                details={"evidence": validation["evidence"]},
            )
        if target == "HUMAN_APPROVED" and not validation["eligible_for"]["human_approved"]:
            raise ValidationError("memory lacks the evidence required for human approval")

        approval = None
        if permission.requires_approval:
            approval = self.approvals.require_or_create(
                approval_id,
                operation="memory.promote",
                params=params,
                resource=f"memory:{memory_id}",
                resource_version=memory["version"],
                requested_by=actor,
                summary=(
                    f"Promote memory {memory_id} ({memory['subject']}) from {memory['trust']} "
                    f"to {target} at version {memory['version']}"
                ),
            )
            self.approvals.consume(approval["id"], actor=actor)

        executor = "system:validator" if actor_kind(actor) == "agent" else actor
        result = self._transition(
            memory_id,
            new_trust=target,
            actor=executor,
            reason=reason or f"promoted by {actor}",
            validation=validation,
            approval_id=approval["id"] if approval else None,
        )
        return {"memory": result, "approval_id": approval["id"] if approval else None}

    def revoke(self, memory_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        validate_actor(actor)
        if not reason.strip():
            raise ValidationError("a revocation reason is required")
        memory = self.get(memory_id)
        if memory["trust"] == "REVOKED":
            raise ConflictError("memory is already revoked")
        permission = check_permission("memory.revoke", actor, config=self.config)
        if not permission.allowed:
            raise AuthorizationRequired(permission.reason)
        impact = self.graph.impact(memory_id)
        dependent = [item for item in impact["affected"]["memories"] if item != memory_id]
        self._transition(
            memory_id,
            new_trust="REVOKED",
            actor=actor,
            reason=reason,
        )
        marked = self.graph.mark_for_revalidation(dependent)
        self.audit.append(
            actor=actor,
            event_type="memory.revoked",
            resource=f"memory:{memory_id}",
            payload={
                "reason": reason[:500],
                "dependent_memories": dependent[:50],
                "affected_agents": impact["affected"]["agents"][:50],
                "affected_decisions": impact["affected"]["decisions"][:50],
                "potentially_affected_files": impact["affected"]["files"][:50],
                "marked_for_revalidation": marked,
            },
        )
        return {
            "memory": self.get(memory_id),
            "impact": impact,
            "marked_for_revalidation": marked,
        }

    def rollback(
        self, memory_id: str, *, to_version: int, actor: str, reason: str
    ) -> dict[str, Any]:
        validate_actor(actor)
        if not reason.strip():
            raise ValidationError("a rollback reason is required")
        permission = check_permission("memory.rollback", actor, config=self.config)
        if not permission.allowed:
            raise AuthorizationRequired(permission.reason)
        target = self._version(memory_id, to_version)
        if target is None:
            raise NotFoundError(f"memory {memory_id} has no version {to_version}")
        current = self.get(memory_id)
        if to_version >= current["version"]:
            raise ConflictError("rollback target must be older than the current memory version")
        prepared = self._prepare_content(target["content"])
        quarantined = prepared["quarantined"]
        result = self._transition(
            memory_id,
            new_trust="UNTRUSTED",
            actor=actor,
            reason=f"rolled back to version {to_version}: {reason}"[:1000],
            validation={
                "rollback": True,
                "to_version": to_version,
                "revalidation_required": True,
            },
            quarantined=quarantined,
            content_override=prepared["content"],
            parent_refs_override=target["parent_refs"],
            source_override=target["source"],
            evidence_override=target["evidence"],
        )
        return {"memory": result, "rolled_back_to": to_version}

    # -- reads -------------------------------------------------------------
    def get(self, memory_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM memories WHERE id = ?", (memory_id,)).fetchone()
            if not row:
                raise NotFoundError(f"memory not found: {memory_id}")
            version = conn.execute(
                "SELECT * FROM memory_versions WHERE memory_id = ? ORDER BY version DESC LIMIT 1",
                (memory_id,),
            ).fetchone()
            validation = conn.execute(
                "SELECT result FROM memory_validations WHERE memory_id = ? ORDER BY id DESC LIMIT 1",
                (memory_id,),
            ).fetchone()
        memory = dict(row)
        version_dict = dict(version) if version else {}
        memory.update(
            {
                "version": memory["current_version"],
                "content": version_dict.get("content", ""),
                "content_hash": version_dict.get("content_hash", memory["content_hash"]),
                "evidence": _decode(version_dict.get("evidence"), []),
                "source": _decode(version_dict.get("source"), {}),
                "parent_refs": _decode(version_dict.get("parent_refs"), []),
                "approval_id": version_dict.get("approval_id"),
                "quarantined": bool(memory["quarantined"]),
                "needs_revalidation": bool(memory["needs_revalidation"]),
                "pii": bool(memory["pii"]),
                "validation": _decode(validation["result"], {}) if validation else {},
                "status": "quarantined"
                if memory["quarantined"]
                else "revoked"
                if memory["trust"] == "REVOKED"
                else "active",
            }
        )
        return memory

    def _version(self, memory_id: str, version: int) -> dict[str, Any] | None:
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM memory_versions WHERE memory_id = ? AND version = ?",
                (memory_id, version),
            ).fetchone()
        if not row:
            return None
        record = dict(row)
        for key, default in (
            ("evidence", []),
            ("source", {}),
            ("validation", {}),
            ("parent_refs", []),
        ):
            record[key] = _decode(record.get(key), default)
        return record

    def history(self, memory_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM memory_versions WHERE memory_id = ? ORDER BY version",
                (memory_id,),
            ).fetchall()
        history = []
        for row in rows:
            record = dict(row)
            for key, default in (
                ("evidence", []),
                ("source", {}),
                ("validation", {}),
                ("parent_refs", []),
            ):
                record[key] = _decode(record.get(key), default)
            history.append(record)
        if not history:
            raise NotFoundError(f"memory not found: {memory_id}")
        return history

    def list(
        self,
        *,
        trust: str | None = None,
        subject: str | None = None,
        quarantined: bool | None = None,
        needs_revalidation: bool | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if trust:
            if trust not in TRUST_LEVELS:
                raise ValidationError(f"trust must be one of {TRUST_LEVELS}")
            clauses.append("trust = ?")
            params.append(trust)
        if subject:
            clauses.append("subject LIKE ?")
            params.append(f"%{subject}%")
        if quarantined is not None:
            clauses.append("quarantined = ?")
            params.append(1 if quarantined else 0)
        if needs_revalidation is not None:
            clauses.append("needs_revalidation = ?")
            params.append(1 if needs_revalidation else 0)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.read() as conn:
            rows = conn.execute(
                f"SELECT id FROM memories {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, max(1, min(limit, 1000))),
            ).fetchall()
        return [self.get(row["id"]) for row in rows]

    # -- use ---------------------------------------------------------------
    def consume(
        self,
        memory_id: str,
        *,
        actor: str,
        decision: str | None = None,
        files: Iterable[str] = (),
    ) -> dict[str, Any]:
        validate_actor(actor)
        if not is_agent(actor) and actor_kind(actor) != "human":
            raise ValidationError("only an agent or human can consume memory")
        memory = self.get(memory_id)
        if memory["trust"] not in TRUSTED_LEVELS:
            raise AuthorizationRequired(
                f"memory {memory_id} is {memory['trust']}; trusted use requires VERIFIED or HUMAN_APPROVED",
                hint="Promote the memory after validation and, where required, human approval.",
            )
        if memory["quarantined"] or memory["needs_revalidation"]:
            raise ConflictError(
                "memory is quarantined or requires revalidation and cannot be consumed"
            )
        file_list = []
        for path in files:
            from ..util.fs import normalise_relative

            file_list.append(normalise_relative(path))
        with self.db.transaction() as conn:
            result = record_consumption(
                conn,
                memory_id=memory_id,
                agent=actor,
                decision_summary=decision,
                files=file_list,
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="memory.consumed",
                resource=f"memory:{memory_id}",
                payload={
                    "decision": result.get("decision") or None,
                    "files": file_list[:50],
                    "trust": memory["trust"],
                },
            )
        return {"memory_id": memory_id, **result}

    # -- impact ------------------------------------------------------------
    def impact(self, memory_id: str) -> dict[str, Any]:
        self.get(memory_id)
        return self.graph.impact(memory_id)

    def needs_revalidation(self) -> list[dict[str, Any]]:
        return self.list(needs_revalidation=True, limit=500)
