"""Capability leases, agent identities and emergency controls.

Security properties enforced here:

* only ``human:*`` and ``system:*`` principals may issue, delegate or revoke a
  lease; an agent can never mint or widen its own authority;
* a child lease is strictly attenuated against its parent (operations,
  filesystem scopes, network destinations, resources and expiry);
* tool-call budgets are consumed atomically for the lease and every ancestor,
  so a delegation tree cannot multiply the parent's budget;
* every read that authorises an operation re-checks status, expiry, agent
  status, project lockdown and the lease binding digest;
* revocation is cascading and terminates registered sandbox runs through their
  cgroup (``cgroup.kill``) before falling back to process-group SIGKILL.
"""

from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from ..audit.chain import AuditLog
from ..config import Config
from ..errors import (
    AuthorizationRequired,
    ConflictError,
    IntegrityError,
    NotFoundError,
    ValidationError,
)
from ..storage.db import Database
from ..util.canonical import digest, is_digest
from ..util.ids import actor_kind, new_id, validate_actor, validate_agent_name
from ..util.time import is_expired, iso_after, now_iso, parse_iso

OPERATION_RE = re.compile(r"^(?:\*|[a-z][a-z0-9]*(?:[._:/-][a-z0-9*]+)*)$")
AGENT_STATUSES = {"active", "disabled"}
LEASE_STATUSES = {"active", "revoked", "expired", "exhausted"}
RESOURCE_KEYS = {
    "cpu_seconds",
    "cpu_percent",
    "memory_mb",
    "storage_mb",
    "pids",
    "timeout_seconds",
    "file_size_mb",
    "open_files",
}
RESOURCE_LIMITS = {
    "cpu_seconds": (1, 86_400),
    "cpu_percent": (1, 100),
    "memory_mb": (16, 1_048_576),
    "storage_mb": (1, 1_048_576),
    "pids": (1, 32_768),
    "timeout_seconds": (1, 86_400),
    "file_size_mb": (1, 1_048_576),
    "open_files": (16, 1_048_576),
}
BINDING_FIELDS = (
    "id",
    "agent_id",
    "agent_actor",
    "issued_by",
    "parent_id",
    "operations",
    "filesystem",
    "network",
    "resources",
    "tool_budget",
    "delegation_depth",
    "created_at",
    "expires_at",
)


class CapabilityDenied(AuthorizationRequired):
    """A lease is missing, expired, revoked, exhausted or out of scope."""

    code = "capability_denied"


def lease_binding(lease: dict[str, Any]) -> str:
    """Return the digest binding a lease to its immutable authority."""

    return digest({field: lease[field] for field in BINDING_FIELDS})


def _normalise_operations(values: Iterable[str]) -> list[str]:
    operations: list[str] = []
    for value in values:
        if not isinstance(value, str) or not OPERATION_RE.fullmatch(value):
            raise ValidationError(f"invalid capability operation: {value!r}")
        if value not in operations:
            operations.append(value)
    if not operations:
        raise ValidationError("a lease must name at least one operation")
    return sorted(operations)


def _normalise_scope(values: Iterable[str], *, field: str) -> list[str]:
    scopes: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValidationError(f"{field} entries must be non-empty strings")
        item = value.strip()
        if item != "*" and ("\x00" in item or item.startswith("-")):
            raise ValidationError(f"unsafe {field} entry: {item!r}")
        if item not in scopes:
            scopes.append(item)
    return sorted(scopes)


def _normalise_resources(resources: dict[str, Any] | None) -> dict[str, int]:
    if resources is None:
        return {}
    if not isinstance(resources, dict):
        raise ValidationError("lease resources must be an object")
    result: dict[str, int] = {}
    for key, value in resources.items():
        if key not in RESOURCE_KEYS:
            raise ValidationError(f"unknown resource limit: {key}")
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationError(f"resource limit {key} must be an integer")
        minimum, maximum = RESOURCE_LIMITS[key]
        if value < minimum or value > maximum:
            raise ValidationError(
                f"resource limit {key} must be between {minimum} and {maximum}"
            )
        result[key] = value
    return dict(sorted(result.items()))


def _operation_matches(pattern: str, operation: str) -> bool:
    if pattern == "*" or pattern == operation:
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-1]  # keep the dot
        return operation.startswith(prefix)
    return False


def _operation_covers(parent: str, child: str) -> bool:
    """True when every operation matched by ``child`` is matched by ``parent``."""

    if parent == "*":
        return True
    if parent == child:
        return True
    if parent.endswith(".*") and child.endswith(".*"):
        return child[:-1].startswith(parent[:-1])
    if parent.endswith(".*") and not child.endswith(".*"):
        return child.startswith(parent[:-1])
    return False


def _path_within(child: str, parent: str) -> bool:
    if parent == "*":
        return True
    child_path = PurePosixPath(child)
    parent_path = PurePosixPath(parent)
    if child_path == parent_path:
        return True
    try:
        child_path.relative_to(parent_path)
    except ValueError:
        return False
    return True


def _scope_covers(parent: list[str], child: list[str], *, field: str) -> bool:
    for item in child:
        if not any(_path_within(item, allowed) for allowed in parent):
            raise CapabilityDenied(
                f"delegation would widen the {field} scope: {item}",
                details={"requested": child, "parent": parent},
            )
    return True


def _network_covers(parent: str, child: str) -> bool:
    if parent == "*" or parent == child:
        return True
    if parent.endswith(":*"):
        return child.rsplit(":", 1)[0] == parent.rsplit(":", 1)[0]
    return False


def _decode(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    lease = dict(row)
    for key in ("operations", "filesystem", "network", "resources", "meta"):
        if key in lease and isinstance(lease[key], str):
            lease[key] = json.loads(lease[key])
    return lease


class CapabilityManager:
    def __init__(self, config: Config, db: Database, audit: AuditLog) -> None:
        self.config = config
        self.db = db
        self.audit = audit

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _require_issuer(actor: str, *, action: str) -> None:
        validate_actor(actor)
        if actor_kind(actor) == "agent":
            raise AuthorizationRequired(
                f"agents may not {action}",
                hint="Capability issuance, delegation and revocation are controller operations.",
            )

    @staticmethod
    def _require_human(actor: str, *, action: str) -> None:
        validate_actor(actor)
        if actor_kind(actor) != "human":
            raise AuthorizationRequired(f"only a human principal may {action}")

    def _lockdown_row(self, conn: sqlite3.Connection) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM lockdown_state WHERE id = 1").fetchone()
        return dict(row) if row else {"active": 0}

    def _ensure_not_locked_down(self, conn: sqlite3.Connection, *, operation: str) -> None:
        state = self._lockdown_row(conn)
        if int(state.get("active") or 0):
            raise CapabilityDenied(
                f"project lockdown is active; {operation} is denied",
                details={
                    "reason": state.get("reason"),
                    "activated_by": state.get("activated_by"),
                    "activated_at": state.get("activated_at"),
                },
            )

    # -- agents ------------------------------------------------------------
    def register_agent(
        self,
        *,
        name: str,
        registered_by: str,
        owner: str | None = None,
        os_user: str | None = None,
        os_uid: int | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_issuer(registered_by, action="register agents")
        agent_name = validate_agent_name(name)
        actor = f"agent:{agent_name}"
        owner = owner or registered_by
        validate_actor(owner)
        if os_user is not None:
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", os_user):
                raise ValidationError("os_user must be a valid Unix account name")
        if os_uid is not None and (isinstance(os_uid, bool) or os_uid < 0):
            raise ValidationError("os_uid must be a non-negative integer")
        agent_id = new_id("agt")
        now = now_iso()
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO agent_identities
                        (id, name, actor, owner, os_user, os_uid, status,
                         created_at, updated_at, meta)
                    VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                    """,
                    (
                        agent_id,
                        agent_name,
                        actor,
                        owner,
                        os_user,
                        os_uid,
                        now,
                        now,
                        json.dumps(meta or {}, sort_keys=True),
                    ),
                )
                self.audit.append(
                    conn=conn,
                    actor=registered_by,
                    event_type="capability.agent_registered",
                    resource=f"agent:{agent_name}",
                    payload={"agent_id": agent_id, "os_user": os_user, "os_uid": os_uid},
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"agent identity already exists: {agent_name}",
                hint="Use 'agentvault agent list' to inspect registered agents.",
            ) from exc
        return self.get_agent(agent_name)

    def get_agent(self, identifier: str) -> dict[str, Any]:
        candidates = [identifier]
        try:
            candidates.append(validate_agent_name(identifier))
        except ValidationError:
            pass
        if identifier.startswith("agent:"):
            candidates.append(identifier.split(":", 1)[1])
        placeholders = ",".join("?" for _ in candidates)
        with self.db.read() as conn:
            row = conn.execute(
                f"SELECT * FROM agent_identities WHERE id IN ({placeholders}) "
                f"OR name IN ({placeholders}) OR actor IN ({placeholders})",
                (*candidates, *candidates, *candidates),
            ).fetchone()
            if not row:
                raise NotFoundError(f"agent identity not found: {identifier}")
            agent = dict(row)
            agent["meta"] = json.loads(agent["meta"])
            agent["lease_counts"] = {
                str(item["status"]): int(item["n"])
                for item in conn.execute(
                    "SELECT status, COUNT(*) AS n FROM capability_leases "
                    "WHERE agent_id = ? GROUP BY status",
                    (agent["id"],),
                )
            }
        return agent

    def list_agents(self, *, status: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT id FROM agent_identities"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY name"
        with self.db.read() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self.get_agent(row["id"]) for row in rows]

    def disable_agent(self, identifier: str, *, disabled_by: str, reason: str = "") -> dict[str, Any]:
        self._require_issuer(disabled_by, action="disable agents")
        agent = self.get_agent(identifier)
        now = now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE agent_identities SET status = 'disabled', updated_at = ? WHERE id = ?",
                (now, agent["id"]),
            )
            lease_ids = [
                row["id"]
                for row in conn.execute(
                    "SELECT id FROM capability_leases WHERE agent_id = ? AND status = 'active'",
                    (agent["id"],),
                )
            ]
            self.audit.append(
                conn=conn,
                actor=disabled_by,
                event_type="capability.agent_disabled",
                resource=f"agent:{agent['name']}",
                payload={"agent_id": agent["id"], "reason": reason},
            )
        revoked = [
            self.revoke(lease_id, actor=disabled_by, reason=reason or "agent disabled")
            for lease_id in lease_ids
        ]
        result = self.get_agent(agent["id"])
        result["revoked_leases"] = [item["lease_id"] for item in revoked]
        return result

    # -- lease reads -------------------------------------------------------
    def get(self, lease_id: str) -> dict[str, Any]:
        self.expire_stale()
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM capability_leases WHERE id = ?", (lease_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"capability lease not found: {lease_id}")
            lease = _decode(row)
            lease["tool_calls_used"] = self._counter(conn, lease_id)
            lease["tool_calls_remaining"] = (
                None
                if lease["tool_budget"] is None
                else max(0, int(lease["tool_budget"]) - lease["tool_calls_used"])
            )
            lease["children"] = [
                row["id"]
                for row in conn.execute(
                    "SELECT id FROM capability_leases WHERE parent_id = ? ORDER BY created_at",
                    (lease_id,),
                )
            ]
            lease["binding_valid"] = lease_binding(lease) == lease["binding"]
        return lease

    def list(
        self,
        *,
        agent: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self.expire_stale()
        query = "SELECT id FROM capability_leases"
        clauses: list[str] = []
        params: list[Any] = []
        if agent:
            agent_record = self.get_agent(agent)
            clauses.append("agent_id = ?")
            params.append(agent_record["id"])
        if status:
            if status not in LEASE_STATUSES:
                raise ValidationError(f"invalid lease status: {status}")
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        with self.db.read() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self.get(row["id"]) for row in rows]

    @staticmethod
    def _counter(conn: sqlite3.Connection, lease_id: str) -> int:
        row = conn.execute(
            "SELECT tool_calls_used FROM lease_counters WHERE lease_id = ?", (lease_id,)
        ).fetchone()
        return int(row["tool_calls_used"]) if row else 0

    def _ancestor_ids(self, conn: sqlite3.Connection, lease_id: str) -> list[str]:
        rows = conn.execute(
            """
            WITH RECURSIVE chain(id, parent_id, depth) AS (
                SELECT id, parent_id, 0 FROM capability_leases WHERE id = ?
                UNION ALL
                SELECT parent.id, parent.parent_id, chain.depth + 1
                FROM capability_leases parent JOIN chain ON parent.id = chain.parent_id
            )
            SELECT id FROM chain ORDER BY depth
            """,
            (lease_id,),
        ).fetchall()
        return [row["id"] for row in rows]

    def _descendant_ids(self, conn: sqlite3.Connection, lease_id: str) -> list[str]:
        rows = conn.execute(
            """
            WITH RECURSIVE tree(id, depth) AS (
                SELECT id, 0 FROM capability_leases WHERE id = ?
                UNION ALL
                SELECT child.id, tree.depth + 1
                FROM capability_leases child JOIN tree ON child.parent_id = tree.id
            )
            SELECT id FROM tree ORDER BY depth, id
            """,
            (lease_id,),
        ).fetchall()
        return [row["id"] for row in rows]

    # -- issuance / delegation --------------------------------------------
    def issue(
        self,
        *,
        agent: str,
        operations: Iterable[str],
        issued_by: str,
        parent_id: str | None = None,
        filesystem: dict[str, Iterable[str]] | None = None,
        network: Iterable[str] | None = None,
        resources: dict[str, Any] | None = None,
        tool_budget: int | None = None,
        ttl_minutes: float | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_issuer(issued_by, action="issue capability leases")
        agent_record = self.get_agent(agent)
        if agent_record["status"] != "active":
            raise CapabilityDenied(f"agent {agent_record['name']} is disabled")

        op_list = _normalise_operations(operations)
        fs = filesystem or {}
        read_scope = _normalise_scope(fs.get("read", []), field="filesystem.read")
        write_scope = _normalise_scope(fs.get("write", []), field="filesystem.write")
        network_scope = _normalise_scope(network or [], field="network")
        resource_limits = _normalise_resources(resources)

        if tool_budget is not None:
            if isinstance(tool_budget, bool) or not isinstance(tool_budget, int):
                raise ValidationError("tool_budget must be an integer or null")
            if tool_budget < 0:
                raise ValidationError("tool_budget must be >= 0")
            if tool_budget > self.config.capabilities.max_tool_budget:
                raise ValidationError(
                    f"tool_budget exceeds the configured maximum "
                    f"({self.config.capabilities.max_tool_budget})"
                )

        ttl = self.config.capabilities.default_ttl_minutes if ttl_minutes is None else ttl_minutes
        if not isinstance(ttl, (int, float)) or isinstance(ttl, bool) or ttl <= 0:
            raise ValidationError("ttl_minutes must be a positive number")
        expires_at = iso_after(minutes=float(ttl))
        delegation_depth = 0

        now = now_iso()
        parent: dict[str, Any] | None = None
        if parent_id:
            with self.db.read() as conn:
                row = conn.execute(
                    "SELECT * FROM capability_leases WHERE id = ?", (parent_id,)
                ).fetchone()
                if not row:
                    raise NotFoundError(f"parent capability lease not found: {parent_id}")
                parent = _decode(row)
                parent_used = self._counter(conn, parent_id)
            self._assert_live(parent, operation=None)
            if parent["status"] != "active":
                raise CapabilityDenied(f"parent lease is {parent['status']}")
            delegation_depth = int(parent["delegation_depth"]) + 1
            if delegation_depth > self.config.capabilities.max_delegation_depth:
                raise CapabilityDenied(
                    "delegation depth limit reached",
                    details={
                        "depth": delegation_depth,
                        "max": self.config.capabilities.max_delegation_depth,
                    },
                )
            for child_op in op_list:
                if not any(_operation_covers(parent_op, child_op) for parent_op in parent["operations"]):
                    raise CapabilityDenied(
                        f"delegation would widen operations: {child_op}",
                        details={"parent": parent["operations"]},
                    )
            _scope_covers(parent["filesystem"]["read"], read_scope, field="filesystem.read")
            _scope_covers(parent["filesystem"]["write"], write_scope, field="filesystem.write")
            for destination in network_scope:
                if not any(_network_covers(allowed, destination) for allowed in parent["network"]):
                    raise CapabilityDenied(
                        f"delegation would widen the network scope: {destination}",
                        details={"parent": parent["network"]},
                    )
            for key, value in resource_limits.items():
                parent_value = parent["resources"].get(key)
                if parent_value is not None and value > parent_value:
                    raise CapabilityDenied(
                        f"delegation would exceed the parent's {key} limit",
                        details={"requested": value, "parent": parent_value},
                    )
            parent_remaining = (
                None
                if parent["tool_budget"] is None
                else max(0, int(parent["tool_budget"]) - parent_used)
            )
            if tool_budget is None:
                tool_budget = parent_remaining
            elif parent_remaining is not None and tool_budget > parent_remaining:
                raise CapabilityDenied(
                    "delegation would exceed the parent's remaining tool budget",
                    details={"requested": tool_budget, "parent_remaining": parent_remaining},
                )
            if parse_iso(parent["expires_at"]) < parse_iso(expires_at):
                expires_at = parent["expires_at"]

        lease_id = new_id("cap")
        lease = {
            "id": lease_id,
            "agent_id": agent_record["id"],
            "agent_actor": agent_record["actor"],
            "issued_by": issued_by,
            "parent_id": parent_id,
            "operations": op_list,
            "filesystem": {"read": read_scope, "write": write_scope},
            "network": network_scope,
            "resources": resource_limits,
            "tool_budget": tool_budget,
            "delegation_depth": delegation_depth,
            "created_at": now,
            "expires_at": expires_at,
        }
        binding = lease_binding(lease)
        with self.db.transaction() as conn:
            self._ensure_not_locked_down(conn, operation="lease issuance")
            conn.execute(
                """
                INSERT INTO capability_leases
                    (id, agent_id, agent_actor, issued_by, parent_id, operations,
                     filesystem, network, resources, tool_budget, delegation_depth,
                     status, created_at, expires_at, binding, meta)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    lease_id,
                    lease["agent_id"],
                    lease["agent_actor"],
                    issued_by,
                    parent_id,
                    json.dumps(lease["operations"], sort_keys=True),
                    json.dumps(lease["filesystem"], sort_keys=True),
                    json.dumps(lease["network"], sort_keys=True),
                    json.dumps(lease["resources"], sort_keys=True),
                    tool_budget,
                    delegation_depth,
                    now,
                    expires_at,
                    binding,
                    json.dumps(meta or {}, sort_keys=True),
                ),
            )
            conn.execute(
                "INSERT INTO lease_counters(lease_id, tool_calls_used, updated_at) VALUES (?, 0, ?)",
                (lease_id, now),
            )
            if parent_id:
                conn.execute(
                    "INSERT INTO lease_delegations(child_id, parent_id, created_at) VALUES (?, ?, ?)",
                    (lease_id, parent_id, now),
                )
            self.audit.append(
                conn=conn,
                actor=issued_by,
                event_type="capability.delegated" if parent_id else "capability.issued",
                resource=f"lease:{lease_id}",
                payload={
                    "agent": agent_record["actor"],
                    "agent_id": agent_record["id"],
                    "parent_id": parent_id,
                    "operations": op_list,
                    "tool_budget": tool_budget,
                    "expires_at": expires_at,
                    "delegation_depth": delegation_depth,
                    "binding": binding,
                },
            )
        return self.get(lease_id)

    def delegate(self, parent_id: str, *, agent: str, issued_by: str, **kwargs: Any) -> dict[str, Any]:
        if "parent_id" in kwargs:
            raise ValidationError("delegate() sets parent_id itself")
        return self.issue(parent_id=parent_id, agent=agent, issued_by=issued_by, **kwargs)

    # -- verification and budget ------------------------------------------
    def _assert_live(self, lease: dict[str, Any], *, operation: str | None) -> None:
        if lease["binding"] and lease_binding(lease) != lease["binding"]:
            raise IntegrityError(
                f"capability lease binding is invalid: {lease['id']}",
                hint="The lease record was modified outside the capability manager.",
            )
        if lease["status"] != "active":
            raise CapabilityDenied(f"capability lease is {lease['status']}")
        if is_expired(lease["expires_at"]):
            raise CapabilityDenied(f"capability lease expired at {lease['expires_at']}")
        if operation is not None and not any(
            _operation_matches(pattern, operation) for pattern in lease["operations"]
        ):
            raise CapabilityDenied(
                f"operation {operation!r} is not covered by the lease",
                details={"operations": lease["operations"]},
            )

    def verify(
        self,
        lease_id: str,
        *,
        operation: str | None = None,
        actor: str | None = None,
    ) -> dict[str, Any]:
        if actor is not None:
            validate_actor(actor)
        self.expire_stale()
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM capability_leases WHERE id = ?", (lease_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"capability lease not found: {lease_id}")
            lease = _decode(row)
            self._assert_live(lease, operation=operation)
            if actor and actor_kind(actor) == "agent" and actor != lease["agent_actor"]:
                raise CapabilityDenied(
                    "an agent may only use its own capability lease",
                    details={"lease_agent": lease["agent_actor"], "actor": actor},
                )
            agent = conn.execute(
                "SELECT status FROM agent_identities WHERE id = ?", (lease["agent_id"],)
            ).fetchone()
            if not agent or agent["status"] != "active":
                raise CapabilityDenied("agent identity is disabled")
            self._ensure_not_locked_down(conn, operation=operation or "lease use")
            lease["tool_calls_used"] = self._counter(conn, lease_id)
            lease["tool_calls_remaining"] = (
                None
                if lease["tool_budget"] is None
                else max(0, int(lease["tool_budget"]) - lease["tool_calls_used"])
            )
            if (
                lease["tool_calls_remaining"] is not None
                and lease["tool_calls_remaining"] <= 0
                and operation is not None
            ):
                raise CapabilityDenied("tool-call budget is exhausted")
            lease["binding_valid"] = True
        return lease

    def consume(
        self,
        lease_id: str,
        *,
        operation: str,
        actor: str,
        amount: int = 1,
    ) -> dict[str, Any]:
        """Atomically spend tool-call budget for a lease and all its ancestors."""

        validate_actor(actor)
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 1:
            raise ValidationError("amount must be a positive integer")
        now = now_iso()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM capability_leases WHERE id = ?", (lease_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"capability lease not found: {lease_id}")
            lease = _decode(row)
            self._assert_live(lease, operation=operation)
            if actor_kind(actor) == "agent" and actor != lease["agent_actor"]:
                raise CapabilityDenied("an agent may only spend its own lease")
            agent = conn.execute(
                "SELECT status FROM agent_identities WHERE id = ?", (lease["agent_id"],)
            ).fetchone()
            if not agent or agent["status"] != "active":
                raise CapabilityDenied("agent identity is disabled")
            self._ensure_not_locked_down(conn, operation=operation)

            chain = self._ancestor_ids(conn, lease_id)
            denial: CapabilityDenied | None = None
            for ancestor_id in chain:
                ancestor_row = conn.execute(
                    "SELECT * FROM capability_leases WHERE id = ?", (ancestor_id,)
                ).fetchone()
                if ancestor_row is None:
                    raise IntegrityError("capability lease ancestry is broken")
                ancestor = _decode(ancestor_row)
                if ancestor["status"] != "active":
                    denial = CapabilityDenied(
                        f"ancestor lease {ancestor_id} is {ancestor['status']}"
                    )
                    break
                if is_expired(ancestor["expires_at"]):
                    denial = CapabilityDenied(f"ancestor lease {ancestor_id} has expired")
                    break
                budget = ancestor["tool_budget"]
                used = self._counter(conn, ancestor_id)
                if budget is not None and used + amount > int(budget):
                    if ancestor_id == lease_id:
                        conn.execute(
                            "UPDATE capability_leases SET status = 'exhausted' WHERE id = ?",
                            (ancestor_id,),
                        )
                        self.audit.append(
                            conn=conn,
                            actor=actor,
                            event_type="capability.exhausted",
                            resource=f"lease:{ancestor_id}",
                            outcome="denied",
                            payload={"operation": operation, "used": used, "budget": budget},
                        )
                    denial = CapabilityDenied(
                        f"tool-call budget exhausted for lease {ancestor_id}",
                        details={"used": used, "budget": budget, "amount": amount},
                    )
                    break

            if denial is None:
                for ancestor_id in chain:
                    conn.execute(
                        """
                        INSERT INTO lease_counters(lease_id, tool_calls_used, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(lease_id) DO UPDATE SET
                            tool_calls_used = tool_calls_used + excluded.tool_calls_used,
                            updated_at = excluded.updated_at
                        """,
                        (ancestor_id, amount, now),
                    )
                used = self._counter(conn, lease_id)
                budget = lease["tool_budget"]
                remaining = None if budget is None else int(budget) - used
                self.audit.append(
                    conn=conn,
                    actor=actor,
                    event_type="capability.used",
                    resource=f"lease:{lease_id}",
                    payload={
                        "operation": operation,
                        "amount": amount,
                        "used": used,
                        "budget": budget,
                        "remaining": remaining,
                    },
                )
            else:
                used = self._counter(conn, lease_id)
                budget = lease["tool_budget"]
                remaining = None if budget is None else int(budget) - used
        if denial is not None:
            raise denial
        return {
            "ok": True,
            "lease_id": lease_id,
            "operation": operation,
            "amount": amount,
            "used": used,
            "budget": budget,
            "remaining": remaining,
        }

    # -- revocation / termination -----------------------------------------
    def revoke(
        self,
        lease_id: str,
        *,
        actor: str,
        reason: str,
        cascade: bool = True,
    ) -> dict[str, Any]:
        self._require_issuer(actor, action="revoke capability leases")
        if not reason or not reason.strip():
            raise ValidationError("a revocation reason is required")
        now = now_iso()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM capability_leases WHERE id = ?", (lease_id,)
            ).fetchone()
            if not row:
                raise NotFoundError(f"capability lease not found: {lease_id}")
            ids = self._descendant_ids(conn, lease_id) if cascade else [lease_id]
            revoked: list[str] = []
            for current in ids:
                current_row = conn.execute(
                    "SELECT status FROM capability_leases WHERE id = ?", (current,)
                ).fetchone()
                if current_row is None:
                    continue
                conn.execute(
                    "UPDATE capability_leases SET status = 'revoked' WHERE id = ?",
                    (current,),
                )
                conn.execute(
                    """
                    INSERT INTO lease_revocations
                        (id, lease_id, revoked_by, reason, cascade, revoked_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (new_id("rev"), current, actor, reason.strip(), int(cascade), now),
                )
                revoked.append(current)
            run_rows = [
                dict(item)
                for item in conn.execute(
                    f"SELECT * FROM agent_runs WHERE status = 'running' "
                    f"AND lease_id IN ({','.join('?' for _ in revoked)})",
                    tuple(revoked),
                )
            ] if revoked else []
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="capability.revoked",
                resource=f"lease:{lease_id}",
                payload={
                    "reason": reason.strip(),
                    "cascade": cascade,
                    "revoked": revoked,
                    "runs": [run["id"] for run in run_rows],
                },
            )
        killed = self._terminate_runs(run_rows, actor=actor, reason=reason.strip())
        return {
            "ok": True,
            "lease_id": lease_id,
            "revoked": revoked,
            "runs_killed": killed,
        }

    def expire_stale(self) -> int:
        now = now_iso()
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT id FROM capability_leases WHERE status = 'active' AND expires_at <= ?",
                (now,),
            ).fetchall()
            if not rows:
                return 0
            for row in rows:
                conn.execute(
                    "UPDATE capability_leases SET status = 'expired' WHERE id = ?",
                    (row["id"],),
                )
                self.audit.append(
                    conn=conn,
                    actor="system:validator",
                    event_type="capability.expired",
                    resource=f"lease:{row['id']}",
                    payload={"expired_at": now},
                )
        return len(rows)

    def _terminate_runs(
        self, runs: list[dict[str, Any]], *, actor: str, reason: str
    ) -> list[str]:
        killed: list[str] = []
        for run in runs:
            self._kill_process(run)
            finished = now_iso()
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE agent_runs SET status = 'killed', finished_at = ? WHERE id = ?",
                    (finished, run["id"]),
                )
                self.audit.append(
                    conn=conn,
                    actor=actor,
                    event_type="capability.run_killed",
                    resource=f"agent_run:{run['id']}",
                    payload={
                        "lease_id": run["lease_id"],
                        "pid": run.get("pid"),
                        "cgroup_path": run.get("cgroup_path"),
                        "reason": reason,
                    },
                )
            killed.append(run["id"])
        return killed

    @staticmethod
    def _kill_process(run: dict[str, Any]) -> None:
        cgroup_path = run.get("cgroup_path")
        if cgroup_path:
            kill_file = Path(cgroup_path) / "cgroup.kill"
            try:
                kill_file.write_text("1", encoding="utf-8")
                return
            except OSError:
                pass
        pid = run.get("pid")
        pgid = run.get("pgid") or pid
        if not pid or pid == os.getpid():
            return
        try:
            os.killpg(int(pgid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            try:
                os.kill(int(pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                return

    # -- run registry ------------------------------------------------------
    def record_run(
        self,
        *,
        run_id: str,
        lease_id: str,
        actor: str,
        pid: int | None = None,
        pgid: int | None = None,
        cgroup_path: str | None = None,
        report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        lease = self.verify(lease_id, operation="sandbox.run", actor=actor)
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO agent_runs
                    (id, lease_id, agent_id, actor, pid, pgid, cgroup_path,
                     status, started_at, finished_at, report)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, NULL, ?)
                """,
                (
                    run_id,
                    lease_id,
                    lease["agent_id"],
                    actor,
                    pid,
                    pgid,
                    cgroup_path,
                    now_iso(),
                    json.dumps(report or {}, sort_keys=True, default=str),
                ),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="capability.run_registered",
                resource=f"agent_run:{run_id}",
                payload={
                    "lease_id": lease_id,
                    "agent_id": lease["agent_id"],
                    "pid": pid,
                    "cgroup_path": cgroup_path,
                },
            )
        return self.get_run(run_id)

    def finish_run(
        self,
        run_id: str,
        *,
        status: str,
        report: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if status not in {"ok", "failed", "timeout", "killed", "spawn_error", "jail_failed"}:
            raise ValidationError(f"invalid run status: {status}")
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM agent_runs WHERE id = ?", (run_id,)).fetchone()
            if not row:
                raise NotFoundError(f"agent run not found: {run_id}")
            if row["status"] == "killed":
                # Revocation wins the race: a launcher must not rewrite the
                # forensic record back to a normal completion status.
                conn.execute(
                    "UPDATE agent_runs SET report = ? WHERE id = ?",
                    (
                        json.dumps(report or {}, sort_keys=True, default=str),
                        run_id,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE agent_runs SET status = ?, finished_at = ?, report = ? WHERE id = ?",
                    (
                        status,
                        now_iso(),
                        json.dumps(report or {}, sort_keys=True, default=str),
                        run_id,
                    ),
                )
        return self.get_run(run_id)

    def get_run(self, run_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM agent_runs WHERE id = ?", (run_id,)).fetchone()
            if not row:
                raise NotFoundError(f"agent run not found: {run_id}")
            record = dict(row)
            record["report"] = json.loads(record["report"])
            return record

    def list_runs(
        self,
        *,
        lease_id: str | None = None,
        agent: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if lease_id:
            clauses.append("lease_id = ?")
            params.append(lease_id)
        if agent:
            clauses.append("agent_id = ?")
            params.append(self.get_agent(agent)["id"])
        if status:
            clauses.append("status = ?")
            params.append(status)
        query = "SELECT id FROM agent_runs"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY started_at DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        with self.db.read() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self.get_run(row["id"]) for row in rows]

    def kill(
        self,
        *,
        actor: str,
        lease_id: str | None = None,
        agent: str | None = None,
        all_runs: bool = False,
        reason: str,
    ) -> dict[str, Any]:
        self._require_issuer(actor, action="terminate agent runs")
        if not any((lease_id, agent, all_runs)):
            raise ValidationError("choose a lease, an agent, or --all")
        clauses = ["status = 'running'"]
        params: list[Any] = []
        if lease_id:
            clauses.append("lease_id = ?")
            params.append(lease_id)
        if agent:
            clauses.append("agent_id = ?")
            params.append(self.get_agent(agent)["id"])
        with self.db.read() as conn:
            runs = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM agent_runs WHERE " + " AND ".join(clauses), params
                )
            ]
        killed = self._terminate_runs(runs, actor=actor, reason=reason)
        return {"ok": True, "runs_killed": killed, "count": len(killed)}

    # -- emergency controls ------------------------------------------------
    def lockdown(self, *, actor: str, reason: str) -> dict[str, Any]:
        self._require_human(actor, action="activate the emergency lockdown")
        if not reason or not reason.strip():
            raise ValidationError("a lockdown reason is required")
        now = now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE lockdown_state
                SET active = 1, reason = ?, activated_by = ?, activated_at = ?,
                    released_by = NULL, released_at = NULL
                WHERE id = 1
                """,
                (reason.strip(), actor, now),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="emergency.lockdown",
                resource=f"project:{self.config.project_id}",
                payload={"reason": reason.strip()},
            )
        return self.status()

    def unlock(self, *, actor: str, reason: str = "") -> dict[str, Any]:
        self._require_human(actor, action="release the emergency lockdown")
        now = now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE lockdown_state
                SET active = 0, released_by = ?, released_at = ?
                WHERE id = 1
                """,
                (actor, now),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="emergency.unlocked",
                resource=f"project:{self.config.project_id}",
                payload={"reason": reason},
            )
        return self.status()

    def status(self) -> dict[str, Any]:
        self.expire_stale()
        with self.db.read() as conn:
            lockdown = self._lockdown_row(conn)
            leases = {
                str(row["status"]): int(row["n"])
                for row in conn.execute(
                    "SELECT status, COUNT(*) AS n FROM capability_leases GROUP BY status"
                )
            }
            agents = {
                str(row["status"]): int(row["n"])
                for row in conn.execute(
                    "SELECT status, COUNT(*) AS n FROM agent_identities GROUP BY status"
                )
            }
            running = conn.execute(
                "SELECT COUNT(*) AS n FROM agent_runs WHERE status = 'running'"
            ).fetchone()["n"]
        return {
            "lockdown": {
                "active": bool(int(lockdown.get("active") or 0)),
                "reason": lockdown.get("reason"),
                "activated_by": lockdown.get("activated_by"),
                "activated_at": lockdown.get("activated_at"),
                "released_by": lockdown.get("released_by"),
                "released_at": lockdown.get("released_at"),
            },
            "agents": agents,
            "leases": leases,
            "running_runs": int(running),
        }
