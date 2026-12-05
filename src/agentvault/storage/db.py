"""SQLite access layer.

Rules enforced here:

* every connection uses WAL, ``foreign_keys=ON`` and a busy timeout;
* writes use ``BEGIN IMMEDIATE`` so read-modify-write races fail fast;
* statements are parameterised (no string-formatted SQL);
* the audit table is append-only through triggers, not convention.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..errors import IntegrityError

SCHEMA_VERSION = 3

_MIGRATION_1 = """
CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE state_versions (
    version INTEGER PRIMARY KEY,
    parent_hash TEXT,
    digest TEXT NOT NULL UNIQUE,
    doc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE memories (
    id TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    current_version INTEGER NOT NULL,
    trust TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 0,
    quarantine_reason TEXT,
    needs_revalidation INTEGER NOT NULL DEFAULT 0,
    content_hash TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'none',
    pii INTEGER NOT NULL DEFAULT 0,
    meta TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_memories_subject ON memories(subject);
CREATE INDEX idx_memories_trust ON memories(trust);
CREATE INDEX idx_memories_hash ON memories(content_hash);

CREATE TABLE memory_versions (
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE RESTRICT,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    trust TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence TEXT NOT NULL,
    source TEXT NOT NULL,
    validation TEXT NOT NULL,
    approval_id TEXT,
    parent_refs TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (memory_id, version)
);

CREATE TABLE memory_links (
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE RESTRICT,
    linked_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (memory_id, linked_id, relation)
);

CREATE TABLE memory_validations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    memory_id TEXT NOT NULL REFERENCES memories(id) ON DELETE RESTRICT,
    memory_version INTEGER NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    result TEXT NOT NULL
);
CREATE INDEX idx_memval_memory ON memory_validations(memory_id);

CREATE TABLE nodes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_nodes_kind ON nodes(kind);

CREATE TABLE edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    dst TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    relation TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE (src, dst, relation)
);
CREATE INDEX idx_edges_src ON edges(src);
CREATE INDEX idx_edges_dst ON edges(dst);

CREATE TABLE transactions (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    state_version INTEGER NOT NULL DEFAULT 0,
    workflow_id TEXT,
    payload TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    checks TEXT NOT NULL DEFAULT '[]',
    approval_id TEXT,
    requested_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    committed_at TEXT,
    result TEXT,
    error TEXT
);
CREATE UNIQUE INDEX idx_tx_fingerprint_active
    ON transactions(fingerprint) WHERE status IN ('proposed', 'validated', 'authorized');
CREATE INDEX idx_tx_status ON transactions(status);

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    params TEXT NOT NULL,
    params_digest TEXT NOT NULL,
    resource TEXT NOT NULL,
    resource_version INTEGER NOT NULL,
    risk TEXT NOT NULL,
    summary TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    reason TEXT,
    signature TEXT,
    signature_key_id TEXT,
    consumed_at TEXT,
    consumed_by TEXT,
    meta TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_approvals_status ON approvals(status);
CREATE INDEX idx_approvals_operation ON approvals(operation);

CREATE TABLE audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL,
    transaction_id TEXT,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE
);
CREATE INDEX idx_audit_type ON audit_events(event_type);
CREATE INDEX idx_audit_resource ON audit_events(resource);
CREATE TRIGGER audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
CREATE TRIGGER audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE audit_signatures (
    seq INTEGER PRIMARY KEY REFERENCES audit_events(seq) ON DELETE RESTRICT,
    key_id TEXT NOT NULL,
    signature TEXT NOT NULL,
    alg TEXT NOT NULL,
    signed_at TEXT NOT NULL
);

CREATE TABLE workflows (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    paused_at TEXT,
    pause_reason TEXT,
    budget TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE workflow_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id TEXT NOT NULL REFERENCES workflows(id) ON DELETE RESTRICT,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    action TEXT NOT NULL,
    action_key TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}',
    tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    usage_supplied INTEGER NOT NULL DEFAULT 0,
    handoff_from TEXT,
    handoff_to TEXT,
    chain TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_wfe_workflow ON workflow_events(workflow_id);
CREATE INDEX idx_wfe_action ON workflow_events(workflow_id, action_key);

CREATE TABLE workflow_pauses (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES workflows(id) ON DELETE RESTRICT,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL,
    event_id INTEGER,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT,
    approval_id TEXT
);
CREATE INDEX idx_pauses_workflow ON workflow_pauses(workflow_id);

CREATE TABLE tool_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    request TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    response TEXT NOT NULL,
    response_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    live INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_tool_digest ON tool_events(request_digest);

CREATE TABLE replay_runs (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    report TEXT NOT NULL DEFAULT '{}'
);
"""

_MIGRATION_2 = """
CREATE TABLE sandbox_runs (
    id TEXT PRIMARY KEY,
    profile TEXT NOT NULL,
    network_mode TEXT NOT NULL,
    actor TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    target_digest TEXT NOT NULL,
    target_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    exit_code INTEGER,
    status TEXT NOT NULL,
    enforcement_verified INTEGER NOT NULL DEFAULT 0,
    report TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_sandbox_started ON sandbox_runs(started_at);
CREATE INDEX idx_sandbox_status ON sandbox_runs(status);
"""


_MIGRATION_3 = """
CREATE TABLE agent_identities (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    actor TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    os_user TEXT,
    os_uid INTEGER,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_agent_identities_status ON agent_identities(status);

CREATE TABLE capability_leases (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE RESTRICT,
    agent_actor TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    parent_id TEXT REFERENCES capability_leases(id) ON DELETE RESTRICT,
    operations TEXT NOT NULL,
    filesystem TEXT NOT NULL,
    network TEXT NOT NULL,
    resources TEXT NOT NULL,
    tool_budget INTEGER,
    delegation_depth INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    binding TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_capability_leases_agent ON capability_leases(agent_id);
CREATE INDEX idx_capability_leases_status ON capability_leases(status);
CREATE INDEX idx_capability_leases_parent ON capability_leases(parent_id);

CREATE TABLE lease_counters (
    lease_id TEXT PRIMARY KEY REFERENCES capability_leases(id) ON DELETE RESTRICT,
    tool_calls_used INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE lease_delegations (
    child_id TEXT PRIMARY KEY REFERENCES capability_leases(id) ON DELETE RESTRICT,
    parent_id TEXT NOT NULL REFERENCES capability_leases(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_lease_delegations_parent ON lease_delegations(parent_id);

CREATE TABLE lease_revocations (
    id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL REFERENCES capability_leases(id) ON DELETE RESTRICT,
    revoked_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    cascade INTEGER NOT NULL DEFAULT 1,
    revoked_at TEXT NOT NULL
);
CREATE INDEX idx_lease_revocations_lease ON lease_revocations(lease_id);

CREATE TABLE agent_runs (
    id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL REFERENCES capability_leases(id) ON DELETE RESTRICT,
    agent_id TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL,
    pid INTEGER,
    pgid INTEGER,
    cgroup_path TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    report TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_agent_runs_lease ON agent_runs(lease_id);
CREATE INDEX idx_agent_runs_status ON agent_runs(status);

CREATE TABLE lockdown_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    activated_by TEXT,
    activated_at TEXT,
    released_by TEXT,
    released_at TEXT
);
INSERT INTO lockdown_state(id, active) VALUES (1, 0);
"""


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    # -- connections -------------------------------------------------------
    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            conn = sqlite3.connect(
                self.path,
                timeout=10.0,
                isolation_level=None,  # explicit BEGIN statements
                check_same_thread=False,
            )
        except sqlite3.Error as exc:
            raise IntegrityError(f"cannot open database {self.path}: {exc}") from exc
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA trusted_schema=ON")
        except sqlite3.Error as exc:
            conn.close()
            raise IntegrityError(f"database is unusable: {exc}") from exc
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return conn

    @contextmanager
    def transaction(self, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    # -- schema ------------------------------------------------------------
    def ensure(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.read() as conn:
            exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).fetchone()
        if not exists:
            # executescript() commits any open transaction, so the migration
            # script owns BEGIN/COMMIT itself. SQLite DDL is transactional.
            script = (
                "BEGIN IMMEDIATE;\n"
                + _MIGRATION_1
                + "\nINSERT INTO schema_migrations(version, applied_at) "
                "VALUES (1, datetime('now'));\nCOMMIT;\n"
            )
            conn = self.connect()
            try:
                conn.executescript(script)
            except sqlite3.Error as exc:
                raise IntegrityError(f"schema migration failed: {exc}") from exc
            finally:
                conn.close()
        self._migrate()

    def _migrate(self) -> None:
        with self.read() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        current = int(row["v"] or 0)
        if current > SCHEMA_VERSION:
            raise IntegrityError(
                f"database schema version {current} is newer than this AgentVault build ({SCHEMA_VERSION})"
            )
        migrations = {2: _MIGRATION_2, 3: _MIGRATION_3}
        for version in range(current + 1, SCHEMA_VERSION + 1):
            script = migrations.get(version)
            if script is None:
                raise IntegrityError(f"missing database migration for schema version {version}")
            conn = self.connect()
            try:
                conn.executescript(
                    "BEGIN IMMEDIATE;\n"
                    + script
                    + f"\nINSERT INTO schema_migrations(version, applied_at) VALUES ({version}, datetime('now'));\n"
                    + "COMMIT;\n"
                )
            except sqlite3.Error as exc:
                raise IntegrityError(f"schema migration {version} failed: {exc}") from exc
            finally:
                conn.close()

    def integrity_check(self) -> str:
        with self.read() as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
        return str(row[0]) if row else "unknown"

    def vacuum(self) -> None:
        with self.read() as conn:
            conn.execute("VACUUM")

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
        return [dict(row) for row in cursor.fetchall()]

    @staticmethod
    def row(cursor: sqlite3.Cursor) -> dict[str, Any] | None:
        found = cursor.fetchone()
        return dict(found) if found else None
