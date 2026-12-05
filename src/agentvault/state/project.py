"""Project creation and open-context wiring."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..approvals.manager import ApprovalManager
from ..audit.chain import AuditLog
from ..config import Config
from ..errors import ConflictError, ValidationError
from ..storage.db import Database
from ..util.fs import atomic_write_bytes
from ..util.time import now_iso
from .manager import StateManager


@dataclass
class Project:
    config: Config
    db: Database
    audit: AuditLog
    approvals: ApprovalManager
    state: StateManager
    initial_state: dict[str, Any]

    @property
    def root(self) -> Path:
        return self.config.root


def open_project(root: str | Path) -> tuple[Config, Database, AuditLog, ApprovalManager, StateManager]:
    config = Config.load(root)
    config.ensure_dirs()
    db = Database(config.db_path)
    db.ensure()
    audit = AuditLog(db, config)
    approvals = ApprovalManager(config, db, audit)
    state = StateManager(config, db, audit, approvals)
    return config, db, audit, approvals, state


def initialize_project(root: str | Path, *, name: str | None = None) -> Project:
    root_path = Path(root).expanduser().resolve()
    if root_path.exists() and not root_path.is_dir():
        raise ValidationError(f"project root is not a directory: {root_path}")
    root_path.mkdir(parents=True, exist_ok=True)
    config_path = root_path / "agentvault.toml"
    state_path = root_path / "state.lock.json"
    if config_path.exists() or state_path.exists():
        raise ConflictError(
            f"{root_path} already contains an AgentVault project",
            hint="Refusing to overwrite existing files. Use a new directory.",
        )
    runtime = root_path / ".agentvault"
    if runtime.exists() and any(runtime.iterdir()):
        raise ConflictError(
            f"{runtime} already exists and is not empty",
            hint="Refusing to initialise over existing runtime data.",
        )

    config = Config.create_default(root_path, name=name)
    config.ensure_dirs()
    atomic_write_bytes(
        config_path,
        config.to_toml().encode("utf-8"),
        mode=0o644,
    )
    salt_path = config.salt_path
    if not salt_path.exists():
        atomic_write_bytes(salt_path, secrets.token_bytes(32), mode=0o600)

    db = Database(config.db_path)
    db.ensure()
    audit = AuditLog(db, config)
    approvals = ApprovalManager(config, db, audit)
    state = StateManager(config, db, audit, approvals)
    initial = state.create_initial()
    return Project(
        config=config,
        db=db,
        audit=audit,
        approvals=approvals,
        state=state,
        initial_state=initial,
    )


def project_status(
    config: Config, db: Database, audit: AuditLog, state: StateManager
) -> dict[str, Any]:
    doc = state.load()
    trust_counts: dict[str, int] = {}
    quarantined = 0
    with db.read() as conn:
        for row in conn.execute("SELECT trust, quarantined, COUNT(*) AS n FROM memories GROUP BY trust, quarantined"):
            trust_counts[str(row["trust"])] = trust_counts.get(str(row["trust"]), 0) + int(row["n"])
            quarantined += int(row["n"]) if int(row["quarantined"]) else 0
        pending_tx = conn.execute(
            "SELECT COUNT(*) AS n FROM transactions WHERE status IN ('proposed','validated','authorized')"
        ).fetchone()["n"]
        pending_approvals = conn.execute(
            "SELECT COUNT(*) AS n FROM approvals WHERE status = 'pending'"
        ).fetchone()["n"]
        paused = conn.execute(
            "SELECT COUNT(*) AS n FROM workflows WHERE status = 'paused'"
        ).fetchone()["n"]
        last_audit = conn.execute(
            "SELECT seq, hash, ts FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        lease_rows = conn.execute(
            "SELECT status, COUNT(*) AS n FROM capability_leases GROUP BY status"
        ).fetchall()
        leases = {str(row["status"]): int(row["n"]) for row in lease_rows}
        lockdown = conn.execute(
            "SELECT active, reason FROM lockdown_state WHERE id = 1"
        ).fetchone()
    return {
        "project": {
            "id": config.project_id,
            "name": config.project_name,
            "root": str(config.root),
        },
        "state": {
            "version": doc["state_version"],
            "locked": doc["locked"],
            "integrity": doc["integrity"]["digest"],
            "files": len(doc["files"]),
            "updated_at": doc["updated_at"],
        },
        "memory": {"trust_counts": trust_counts, "quarantined": quarantined},
        "transactions": {"active": int(pending_tx)},
        "approvals": {"pending": int(pending_approvals)},
        "workflows": {"paused": int(paused)},
        "capabilities": {
            "leases": leases,
            "lockdown_active": bool(int(lockdown["active"])) if lockdown else False,
            "lockdown_reason": (lockdown["reason"] if lockdown else None),
        },
        "audit": {
            "events": int(last_audit["seq"]) if last_audit else 0,
            "head": last_audit["hash"] if last_audit else None,
        },
        "config": {
            "network_enabled": config.network.enabled,
            "protocol_version": config.state.protocol_version,
        },
    }


def project_header(config: Config, *, version: str) -> str:
    return f"AgentVault {version}  project={config.project_name} ({config.project_id})  {now_iso()}"
