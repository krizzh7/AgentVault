"""State lifecycle: lock, unlock, diff, verify, rollback, export and import."""

from __future__ import annotations

import copy
import fcntl
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..approvals.manager import ApprovalManager
from ..audit.chain import AuditLog
from ..config import Config
from ..errors import (
    AuthorizationRequired,
    ConflictError,
    IntegrityError,
    NotFoundError,
    UsageError,
    ValidationError,
)
from ..storage.db import Database
from ..util.canonical import digest, digest_bytes, is_digest
from ..util.fs import atomic_write_bytes, read_bytes_limited, safe_project_path, sha256_file
from ..util.ids import actor_kind, new_id, validate_actor
from ..util.time import now_iso
from ..validation.policy import check_permission
from .protocol import (
    PROTOCOL_VERSION,
    compact_summary,
    integrity_of,
    load_document_bytes,
    migrate_document,
    require_valid_document,
    seal,
    to_bytes,
    validate_document,
)

IGNORED_DIRS = {
    ".git",
    ".agentvault",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}
MAX_TRACKED_FILES = 5000


def collect_files(
    config: Config, inputs: list[str] | None, *, existing: list[dict[str, Any]] | None = None
) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect project files and hash them. Returns (entries, skipped)."""

    root = config.root
    state_path = config.state_path.resolve()
    selected: set[Path] = set()
    warnings: list[str] = []

    if inputs:
        for raw in inputs:
            target = safe_project_path(root, raw, must_exist=True)
            if target.is_dir():
                for path in sorted(target.rglob("*")):
                    if path.is_symlink():
                        continue
                    if not path.is_file():
                        continue
                    if any(part in IGNORED_DIRS for part in path.relative_to(root).parts):
                        continue
                    selected.add(path)
            elif target.is_file():
                selected.add(target)
            else:
                raise ValidationError(f"not a file or directory: {raw}")
    else:
        for entry in existing or []:
            try:
                target = safe_project_path(root, entry["path"], must_exist=False)
            except ValidationError as exc:
                warnings.append(f"skipped {entry.get('path')}: {exc}")
                continue
            if target.is_file() and not target.is_symlink():
                selected.add(target)

    if len(selected) > MAX_TRACKED_FILES:
        raise ValidationError(
            f"refusing to track more than {MAX_TRACKED_FILES} files; narrow --path"
        )

    now = now_iso()
    entries: list[dict[str, Any]] = []
    for target in sorted(selected, key=lambda p: p.relative_to(root).as_posix()):
        if target.resolve() == state_path:
            continue
        relative = target.relative_to(root).as_posix()
        try:
            size = target.stat().st_size
            if size > config.state.max_file_bytes:
                warnings.append(f"skipped {relative}: exceeds max_file_bytes")
                continue
            file_hash = sha256_file(target, max_bytes=config.state.max_file_bytes)
        except (OSError, ValidationError, UsageError) as exc:
            warnings.append(f"skipped {relative}: {exc}")
            continue
        entries.append(
            {
                "path": relative,
                "sha256": file_hash,
                "size": size,
                "protected": config.state.is_protected(relative),
                "tracked_at": now,
            }
        )
    entries.sort(key=lambda item: item["path"])
    if inputs and not entries:
        raise ValidationError("no trackable files were found at the given paths")
    return entries, warnings


def diff_file_entries(
    old: list[dict[str, Any]], new: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    old_map = {item["path"]: item for item in old}
    new_map = {item["path"]: item for item in new}
    changes: list[dict[str, Any]] = []
    for path in sorted(set(old_map) | set(new_map)):
        before = old_map.get(path)
        after = new_map.get(path)
        if before is None and after is not None:
            changes.append(
                {
                    "path": path,
                    "change": "added",
                    "old_sha256": None,
                    "new_sha256": after["sha256"],
                    "protected": bool(after.get("protected")),
                }
            )
        elif before is not None and after is None:
            changes.append(
                {
                    "path": path,
                    "change": "removed",
                    "old_sha256": before["sha256"],
                    "new_sha256": None,
                    "protected": bool(before.get("protected")),
                }
            )
        elif before is not None and after is not None and before["sha256"] != after["sha256"]:
            changes.append(
                {
                    "path": path,
                    "change": "modified",
                    "old_sha256": before["sha256"],
                    "new_sha256": after["sha256"],
                    "protected": bool(before.get("protected") or after.get("protected")),
                }
            )
    return changes


class StateManager:
    def __init__(
        self, config: Config, db: Database, audit: AuditLog, approvals: ApprovalManager
    ) -> None:
        self.config = config
        self.db = db
        self.audit = audit
        self.approvals = approvals

    # -- infrastructure ----------------------------------------------------
    @contextmanager
    def exclusive(self) -> Iterator[None]:
        self.config.runtime_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.config.flock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def exists(self) -> bool:
        return self.config.state_path.is_file()

    def load(self) -> dict[str, Any]:
        if not self.exists():
            raise NotFoundError(
                "state.lock.json not found",
                hint="Run 'agentvault init' to create a project.",
            )
        data = read_bytes_limited(self.config.state_path, max_bytes=32 * 1024 * 1024)
        doc = load_document_bytes(data)
        require_valid_document(doc)
        return doc

    def load_snapshot(self, version: int) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT doc, digest FROM state_versions WHERE version = ?", (version,)
            ).fetchone()
        if not row:
            raise NotFoundError(f"state version {version} is not recorded")
        doc = json.loads(row["doc"])
        require_valid_document(doc)
        if integrity_of(doc) != row["digest"]:
            raise IntegrityError(f"stored state version {version} has been modified")
        return doc

    def versions(self) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT version, parent_hash, digest, created_at, actor, reason "
                "FROM state_versions ORDER BY version"
            ).fetchall()
        return [dict(row) for row in rows]

    # -- commit ------------------------------------------------------------
    def _commit_locked(
        self,
        current: dict[str, Any] | None,
        doc: dict[str, Any],
        *,
        actor: str,
        reason: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        version = (int(current["state_version"]) + 1) if current else 1
        parent = integrity_of(current) if current else None
        working = copy.deepcopy(doc)
        working["state_version"] = version
        working["parent_state_hash"] = parent
        working["updated_at"] = now_iso()
        with self.db.read() as conn:
            head_row = conn.execute(
                "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        if head_row:
            working["audit"] = {"head_hash": head_row["hash"], "event_count": int(head_row["seq"])}
        else:
            working["audit"] = {
                "head_hash": "sha256:" + "0" * 64,
                "event_count": 0,
            }
        sealed = seal(working)
        errors = validate_document(sealed)
        if errors:
            raise IntegrityError(
                "refusing to write an invalid state document",
                details={"errors": errors[:20]},
            )
        if current is not None and self.exists():
            on_disk = self.load()
            if integrity_of(on_disk) != integrity_of(current):
                raise ConflictError(
                    "state.lock.json changed on disk during this operation",
                    hint="Retry the command so it operates on the latest state.",
                )
        state_json = json.dumps(sealed, sort_keys=True, separators=(",", ":"))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO state_versions(version, parent_hash, digest, doc, created_at, actor, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    version,
                    parent,
                    integrity_of(sealed),
                    state_json,
                    sealed["updated_at"],
                    actor,
                    reason[:1000],
                ),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type=event_type,
                resource=f"state:{self.config.project_id}",
                payload={
                    **payload,
                    "state_version": version,
                    "state_digest": integrity_of(sealed),
                },
            )
            atomic_write_bytes(self.config.state_path, to_bytes(sealed), mode=0o644)
        return sealed

    # -- create ------------------------------------------------------------
    def create_initial(self, *, actor: str = "system:initiator") -> dict[str, Any]:
        validate_actor(actor)
        with self.exclusive():
            if self.exists():
                raise ConflictError(
                    "state.lock.json already exists; refusing to overwrite it"
                )
            with self.db.read() as conn:
                row = conn.execute(
                    "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
            if row is None:
                event = self.audit.append(
                    actor=actor,
                    event_type="project.initialized",
                    resource=f"project:{self.config.project_id}",
                    payload={
                        "project": self.config.project_name,
                        "protocol_version": PROTOCOL_VERSION,
                    },
                )
                head_hash = event["hash"]
                head_count = event["seq"]
            else:
                head_hash = row["hash"]
                head_count = int(row["seq"])
            from .protocol import initial_document

            doc = initial_document(self.config, audit_head=head_hash, audit_count=head_count)
            sealed = self._commit_locked(
                None,
                doc,
                actor=actor,
                reason="initial state",
                event_type="state.created",
                payload={"protocol_version": PROTOCOL_VERSION},
            )
            return sealed

    # -- lock / unlock -----------------------------------------------------
    def lock(
        self,
        *,
        actor: str,
        reason: str,
        paths: list[str] | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        if not reason.strip():
            raise ValidationError("a lock reason is required")
        with self.exclusive():
            current = self.load()
            tracked = current.get("files", [])
            if not paths and not tracked:
                raise UsageError(
                    "nothing to lock yet",
                    hint="Pass one or more --path arguments (files or directories).",
                )
            entries, warnings = collect_files(self.config, paths, existing=tracked)
            changes = diff_file_entries(tracked, entries)
            if not paths:
                # Refresh mode also records deletions of tracked files.
                changes = diff_file_entries(tracked, entries)
            protected = [change for change in changes if change["protected"]]
            approval = None
            if protected and self.config.state.require_approval_for_protected_changes:
                if actor_kind(actor) == "agent":
                    summary = describe_protected_changes(protected)
                    approval = self.approvals.require_or_create(
                        approval_id,
                        operation="state.lock",
                        params={"changes": protected},
                        resource=f"project:{self.config.project_id}",
                        resource_version=int(current["state_version"]),
                        requested_by=actor,
                        summary=summary,
                    )
                    self.approvals.consume(approval["id"], actor=actor)

            working = copy.deepcopy(current)
            working["files"] = entries
            working["locked"] = True
            working["lock"] = {
                "locked_by": actor,
                "locked_at": now_iso(),
                "reason": reason[:500],
            }
            self._sync_document(working)
            if approval:
                approved = working.setdefault("approved_changes", [])
                approved.append(
                    {
                        "transaction_id": new_id("tx"),
                        "approval_id": approval["id"],
                        "description": "protected file changes approved for state lock"[:500],
                        "approved_by": approval.get("decided_by") or "human:unknown",
                        "approved_at": approval.get("decided_at") or now_iso(),
                    }
                )
                working["approved_changes"] = approved[-100:]
            sealed = self._commit_locked(
                current,
                working,
                actor=actor,
                reason=reason,
                event_type="state.locked",
                payload={
                    "files": len(entries),
                    "changes": len(changes),
                    "protected_changes": protected,
                    "approval_id": approval["id"] if approval else None,
                    "warnings": warnings[:20],
                },
            )
            return sealed

    def unlock(self, *, actor: str, reason: str, approval_id: str | None = None) -> dict[str, Any]:
        validate_actor(actor)
        if not reason.strip():
            raise ValidationError("an unlock reason is required")
        with self.exclusive():
            current = self.load()
            if not current["locked"]:
                raise ConflictError("state is not locked")
            approval = None
            if self.config.state.require_approval_for_unlock and actor_kind(actor) == "agent":
                approval = self.approvals.require_or_create(
                    approval_id,
                    operation="state.unlock",
                    params={"state_version": int(current["state_version"]), "locked": True},
                    resource=f"project:{self.config.project_id}",
                    resource_version=int(current["state_version"]),
                    requested_by=actor,
                    summary=f"Unlock state version {current['state_version']} for {self.config.project_name}",
                )
                self.approvals.consume(approval["id"], actor=actor)
            working = copy.deepcopy(current)
            working["locked"] = False
            working["lock"] = None
            return self._commit_locked(
                current,
                working,
                actor=actor,
                reason=reason,
                event_type="state.unlocked",
                payload={"approval_id": approval["id"] if approval else None},
            )

    # -- sync --------------------------------------------------------------
    def _sync_document(self, doc: dict[str, Any]) -> None:
        try:
            with self.db.read() as conn:
                rows = conn.execute(
                    "SELECT id, subject, created_by, created_at, trust, approval_status, "
                    "content_hash FROM memories ORDER BY id"
                ).fetchall()
                checks_rows = conn.execute(
                    "SELECT memory_id, validation FROM memory_versions ORDER BY memory_id, version"
                ).fetchall()
        except sqlite3.Error:
            return

        latest_checks: dict[str, dict[str, Any]] = {}
        for row in checks_rows:
            try:
                latest_checks[row["memory_id"]] = json.loads(row["validation"])
            except (TypeError, ValueError):
                continue

        decisions: list[dict[str, Any]] = []
        claims: list[dict[str, Any]] = []
        evidence: list[dict[str, Any]] = []
        agents: dict[str, dict[str, Any]] = {
            item["id"]: item for item in doc.get("agents", []) if isinstance(item, dict)
        }
        decision_seen: set[str] = set()
        claim_seen: set[str] = set()

        for row in rows:
            memory_id = row["id"]
            trust = row["trust"]
            suffix = digest({"memory": memory_id})[7:23]
            created_by = row["created_by"]
            if created_by.startswith("agent:") and created_by not in agents:
                agents[created_by] = {
                    "id": created_by,
                    "role": "agent",
                    "trust": "untrusted",
                    "registered_at": row["created_at"],
                }
            if trust in ("VERIFIED", "HUMAN_APPROVED"):
                decision_id = f"dec_{suffix}"
                if decision_id not in decision_seen:
                    decision_seen.add(decision_id)
                    decisions.append(
                        {
                            "id": decision_id,
                            "agent": created_by,
                            "summary": f"{row['subject']} [{trust}]"[:1000],
                            "memory_ids": [memory_id],
                            "created_at": row["created_at"],
                            "state_version": int(doc.get("state_version", 1)),
                            "approval_id": None,
                        }
                    )
            elif trust in ("UNTRUSTED", "PENDING_VERIFICATION"):
                claim_id = f"cl_{suffix}"
                if claim_id not in claim_seen:
                    claim_seen.add(claim_id)
                    claims.append(
                        {
                            "id": claim_id,
                            "agent": created_by,
                            "summary": row["subject"][:500],
                            "memory_id": memory_id,
                            "reason": f"trust status {trust}",
                            "created_at": row["created_at"],
                        }
                    )
            validation = latest_checks.get(memory_id, {})
            evidence_block = validation.get("evidence") if isinstance(validation, dict) else None
            checks = evidence_block.get("checks") if isinstance(evidence_block, dict) else None
            for index, check in enumerate(checks or []):
                if not isinstance(check, dict):
                    continue
                ev_id = "ev_" + digest({"memory": memory_id, "index": index})[7:23]
                evidence.append(
                    {
                        "id": ev_id,
                        "kind": str(check.get("kind", "document")),
                        "ref": str(check.get("ref", ""))[:2048],
                        "sha256": check.get("actual_sha256") or check.get("expected_sha256"),
                        "status": str(check.get("status", "unknown"))[:80],
                        "captured_at": row["created_at"],
                        "note": str(check.get("detail", ""))[:500] or None,
                    }
                )

        doc["verified_decisions"] = decisions[:5000]
        doc["unverified_claims"] = claims[:5000]
        doc["evidence"] = evidence[:5000]
        doc["agents"] = sorted(agents.values(), key=lambda item: item["id"])

    def sync(self, *, actor: str, reason: str = "synchronise state with memory store") -> dict[str, Any]:
        validate_actor(actor)
        with self.exclusive():
            current = self.load()
            working = copy.deepcopy(current)
            self._sync_document(working)
            return self._commit_locked(
                current,
                working,
                actor=actor,
                reason=reason,
                event_type="state.synced",
                payload={},
            )

    # -- verify ------------------------------------------------------------
    def verify(self, *, deep: bool = False) -> dict[str, Any]:
        report: dict[str, Any] = {
            "ok": False,
            "state_version": None,
            "integrity": None,
            "files": {"checked": 0, "modified": [], "missing": [], "unsafe": []},
            "audit": None,
            "errors": [],
            "deep": deep,
        }
        try:
            doc = self.load()
        except (IntegrityError, ValidationError, NotFoundError) as exc:
            report["errors"].append(str(exc))
            if isinstance(exc, IntegrityError):
                report["errors"].extend(exc.details.get("errors", [])[:20])
            return report

        report["state_version"] = doc["state_version"]
        report["integrity"] = integrity_of(doc)
        errors: list[str] = []
        for entry in doc.get("files", []):
            report["files"]["checked"] += 1
            try:
                path = safe_project_path(self.config.root, entry["path"], must_exist=False)
            except ValidationError as exc:
                report["files"]["unsafe"].append({"path": entry["path"], "error": str(exc)})
                continue
            if not path.is_file():
                report["files"]["missing"].append(entry["path"])
                continue
            try:
                actual = sha256_file(path, max_bytes=self.config.state.max_file_bytes)
            except (OSError, ValidationError) as exc:
                report["files"]["unsafe"].append({"path": entry["path"], "error": str(exc)})
                continue
            if actual != entry["sha256"]:
                report["files"]["modified"].append(
                    {"path": entry["path"], "expected": entry["sha256"], "actual": actual}
                )

        audit_report = self.audit.verify()
        report["audit"] = audit_report.to_dict()
        if not audit_report.ok:
            errors.append("audit chain verification failed")

        if deep:
            snapshots = []
            try:
                with self.db.read() as conn:
                    snapshots = [
                        dict(row)
                        for row in conn.execute(
                            "SELECT version, parent_hash, digest, doc, created_at FROM state_versions "
                            "ORDER BY version"
                        )
                    ]
            except sqlite3.Error as exc:
                errors.append(f"cannot read state history: {exc}")
            previous_digest = None
            for index, snapshot in enumerate(snapshots, start=1):
                if snapshot["version"] != index:
                    errors.append(f"state history gap at version {index}")
                    break
                snapshot_doc = json.loads(snapshot["doc"])
                doc_errors = validate_document(snapshot_doc)
                if doc_errors:
                    errors.append(f"state history version {index} is invalid")
                if integrity_of(snapshot_doc) != snapshot["digest"]:
                    errors.append(f"state history version {index} digest mismatch")
                expected_parent = previous_digest if index > 1 else None
                if snapshot["parent_hash"] != expected_parent:
                    errors.append(f"state history version {index} parent hash mismatch")
                previous_digest = snapshot["digest"]
            if snapshots and snapshots[-1]["digest"] != integrity_of(doc):
                errors.append("current state file is not the latest recorded snapshot")
            if not snapshots:
                errors.append("state history is empty")

        if report["files"]["modified"] or report["files"]["missing"] or report["files"]["unsafe"]:
            errors.append("tracked files changed or disappeared since the last lock")
        report["errors"].extend(errors)
        report["ok"] = not report["errors"]
        return report

    # -- diff --------------------------------------------------------------
    def diff(self, from_version: int | None = None, to_version: int | None = None) -> dict[str, Any]:
        current = self.load()
        to_version = to_version or int(current["state_version"])
        from_version = from_version or max(1, to_version - 1)
        if from_version == to_version:
            raise UsageError("from_version and to_version must differ")
        before = self.load_snapshot(from_version)
        after = self.load_snapshot(to_version)
        file_changes = diff_file_entries(before.get("files", []), after.get("files", []))

        def ids(doc: dict[str, Any], key: str) -> set[str]:
            return {str(item.get("id")) for item in doc.get(key, [])}

        def compare(key: str) -> dict[str, list[str]]:
            old = ids(before, key)
            new = ids(after, key)
            return {"added": sorted(new - old), "removed": sorted(old - new)}

        parent_ok = (
            from_version == 1 or after.get("parent_state_hash") == integrity_of(before)
        ) if to_version == from_version + 1 else None
        return {
            "from_version": from_version,
            "to_version": to_version,
            "files": file_changes,
            "decisions": compare("verified_decisions"),
            "claims": compare("unverified_claims"),
            "constraints": compare("constraints"),
            "agents": compare("agents"),
            "locked": {"from": before.get("locked"), "to": after.get("locked")},
            "budget": {"from": before.get("budget"), "to": after.get("budget")},
            "integrity": {
                "from": integrity_of(before),
                "to": integrity_of(after),
                "parent_link_ok": parent_ok,
            },
        }

    # -- rollback / import / export ---------------------------------------
    def rollback(
        self,
        *,
        to_version: int,
        actor: str,
        reason: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        if not reason.strip():
            raise ValidationError("a rollback reason is required")
        with self.exclusive():
            current = self.load()
            target = self.load_snapshot(to_version)
            if to_version >= int(current["state_version"]):
                raise ConflictError("rollback target must be older than the current state")
            approval = None
            if self.config.state.require_approval_for_rollback and actor_kind(actor) == "agent":
                approval = self.approvals.require_or_create(
                    approval_id,
                    operation="state.rollback",
                    params={"from_version": int(current["state_version"]), "to_version": to_version},
                    resource=f"project:{self.config.project_id}",
                    resource_version=int(current["state_version"]),
                    requested_by=actor,
                    summary=(
                        f"Roll state back from version {current['state_version']} "
                        f"to {to_version}: {reason}"
                    ),
                )
                self.approvals.consume(approval["id"], actor=actor)
            working = copy.deepcopy(target)
            working["rollback"] = {
                "from_version": int(current["state_version"]),
                "to_version": to_version,
                "actor": actor,
                "reason": reason[:500],
                "at": now_iso(),
            }
            working["origin"] = {
                "kind": "rollback",
                "source_digest": integrity_of(target),
                "note": f"restored contents of version {to_version}",
            }
            return self._commit_locked(
                current,
                working,
                actor=actor,
                reason=reason,
                event_type="state.rolled_back",
                payload={
                    "from_version": int(current["state_version"]),
                    "to_version": to_version,
                    "approval_id": approval["id"] if approval else None,
                },
            )

    def export(self, path: str, *, force: bool = False) -> str:
        doc = self.load()
        target = Path(path).expanduser()
        if target.exists() and not force:
            raise ConflictError(
                f"refusing to overwrite existing file: {target}",
                hint="Pass --force to replace it.",
            )
        atomic_write_bytes(target, to_bytes(doc), mode=0o644)
        return str(target)

    def import_file(
        self,
        path: str,
        *,
        actor: str,
        reason: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        source = Path(path).expanduser()
        if not source.is_file():
            raise NotFoundError(f"import file not found: {source}")
        raw = read_bytes_limited(source, max_bytes=32 * 1024 * 1024)
        imported = load_document_bytes(raw)
        errors = validate_document(imported)
        if errors:
            raise IntegrityError(
                "imported state document is invalid",
                details={"errors": errors[:20]},
            )
        original_digest = integrity_of(imported)
        if imported.get("protocol_version") != PROTOCOL_VERSION:
            imported, applied = migrate_document(imported)
            if not applied:
                raise ValidationError("protocol migration did not run")
            require_valid_document(imported)
        if imported["project"]["id"] != self.config.project_id:
            raise ValidationError(
                "imported state belongs to a different project",
                details={
                    "expected": self.config.project_id,
                    "found": imported["project"]["id"],
                },
            )
        source_digest = original_digest
        with self.exclusive():
            current = self.load()
            approval = None
            if self.config.state.require_approval_for_import and actor_kind(actor) == "agent":
                approval = self.approvals.require_or_create(
                    approval_id,
                    operation="state.import",
                    params={"source_digest": source_digest, "target_version": int(current["state_version"])},
                    resource=f"project:{self.config.project_id}",
                    resource_version=int(current["state_version"]),
                    requested_by=actor,
                    summary=f"Import external state ({source_digest[:19]}...) into project",
                )
                self.approvals.consume(approval["id"], actor=actor)
            working = copy.deepcopy(imported)
            working["origin"] = {
                "kind": "imported",
                "source_digest": source_digest,
                "note": f"imported from {source.name}"[:300],
            }
            working["rollback"] = None
            return self._commit_locked(
                current,
                working,
                actor=actor,
                reason=reason,
                event_type="state.imported",
                payload={
                    "source_digest": source_digest,
                    "approval_id": approval["id"] if approval else None,
                },
            )

    # -- registry ----------------------------------------------------------
    def add_agent(self, *, actor: str, agent: str, role: str) -> dict[str, Any]:
        validate_actor(actor)
        validate_actor(agent)
        if actor_kind(agent) != "agent":
            raise ValidationError("agent id must use the agent: prefix")
        if not role.strip() or len(role) > 80:
            raise ValidationError("role must be a non-empty string of at most 80 characters")
        with self.exclusive():
            current = self.load()
            working = copy.deepcopy(current)
            agents = [item for item in working.get("agents", []) if item.get("id") != agent]
            agents.append(
                {
                    "id": agent,
                    "role": role,
                    "trust": "untrusted",
                    "registered_at": now_iso(),
                }
            )
            working["agents"] = sorted(agents, key=lambda item: item["id"])
            return self._commit_locked(
                current,
                working,
                actor=actor,
                reason=f"register {agent}",
                event_type="agent.registered",
                payload={"agent": agent, "role": role},
            )

    def add_constraint(
        self, *, actor: str, text: str, severity: str = "warn"
    ) -> dict[str, Any]:
        validate_actor(actor)
        if severity not in ("info", "warn", "error"):
            raise ValidationError("severity must be info, warn or error")
        if not text.strip():
            raise ValidationError("constraint text must not be empty")
        with self.exclusive():
            current = self.load()
            working = copy.deepcopy(current)
            constraints = working.setdefault("constraints", [])
            constraints.append(
                {
                    "id": new_id("con"),
                    "text": text[:500],
                    "severity": severity,
                    "active": True,
                    "created_by": actor,
                    "created_at": now_iso(),
                }
            )
            return self._commit_locked(
                current,
                working,
                actor=actor,
                reason="add constraint",
                event_type="state.constraint_added",
                payload={"severity": severity, "text": text[:200]},
            )

    # -- reporting ---------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        doc = self.load()
        return compact_summary(doc)


def describe_protected_changes(changes: list[dict[str, Any]]) -> str:
    lines = [f"{change['change']} protected file {change['path']}" for change in changes]
    if len(lines) > 12:
        lines = lines[:12] + [f"... and {len(changes) - 12} more"]
    return "Approve state lock including: " + "; ".join(lines)


def state_permission(config: Config, actor: str, operation: str, params: dict[str, Any]) -> Any:
    return check_permission(operation, actor, config=config, params=params)
