"""Execution monitoring: repeated actions, cycles, retries and budgets."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from ..approvals.manager import ApprovalManager
from ..audit.chain import AuditLog
from ..config import Config
from ..errors import (
    AuthorizationRequired,
    ConflictError,
    NotFoundError,
    ValidationError,
    WorkflowPaused,
)
from ..security.secrets import SecretScanner
from ..storage.db import Database
from ..util.canonical import digest
from ..util.fs import atomic_write_bytes
from ..util.ids import actor_kind, is_agent, new_id, validate_actor
from ..util.time import age_seconds, now_iso
from ..validation.policy import check_permission

PAUSE_APPROVAL_OPERATION = "workflow.resume"


class Monitor:
    def __init__(self, config: Config, db: Database, audit: AuditLog, approvals: ApprovalManager):
        self.config = config
        self.db = db
        self.audit = audit
        self.approvals = approvals
        salt = b"agentvault-default-scan-salt"
        try:
            if config.salt_path.is_file():
                salt = config.salt_path.read_bytes()
        except OSError:
            pass
        self.scanner = SecretScanner(salt=salt, extra_patterns=config.secrets.extra_patterns)

    # -- workflow lifecycle ------------------------------------------------
    def start(
        self,
        *,
        actor: str,
        workflow_id: str | None = None,
        name: str | None = None,
        budget: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        workflow_id = workflow_id or new_id("wf")
        if not workflow_id.startswith("wf_"):
            raise ValidationError("workflow id must start with wf_")
        default_budget = {
            "max_steps": self.config.monitoring.max_steps,
            "max_tokens": self.config.monitoring.max_tokens,
            "max_cost_usd": self.config.monitoring.max_cost_usd,
            "max_duration_seconds": self.config.monitoring.max_duration_seconds,
        }
        if budget:
            for key, value in budget.items():
                if key not in default_budget:
                    raise ValidationError(f"unknown budget key: {key}")
                default_budget[key] = value
        now = now_iso()
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO workflows(id, status, started_at, updated_at, budget, meta) "
                    "VALUES (?, 'running', ?, ?, ?, ?)",
                    (
                        workflow_id,
                        now,
                        now,
                        json.dumps(default_budget, sort_keys=True),
                        json.dumps({"name": name or workflow_id, "actor": actor}, sort_keys=True),
                    ),
                )
                self.audit.append(
                    conn=conn,
                    actor=actor,
                    event_type="workflow.started",
                    resource=f"workflow:{workflow_id}",
                    payload={"budget": default_budget, "name": name},
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"workflow already exists: {workflow_id}") from exc
        return self.get(workflow_id)

    def get(self, workflow_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM workflows WHERE id = ?", (workflow_id,)).fetchone()
        if not row:
            raise NotFoundError(f"workflow not found: {workflow_id}")
        record = dict(row)
        record["budget"] = json.loads(record["budget"])
        record["meta"] = json.loads(record["meta"])
        return record

    def list(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT id FROM workflows"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY started_at DESC LIMIT ?"
        with self.db.read() as conn:
            rows = conn.execute(query, (*params, max(1, min(limit, 1000)))).fetchall()
        return [self.get(row["id"]) for row in rows]

    # -- recording ---------------------------------------------------------
    def record(
        self,
        workflow_id: str,
        *,
        actor: str,
        action: str,
        action_key: str | None = None,
        outcome: str = "success",
        detail: dict[str, Any] | None = None,
        tokens: int | None = None,
        cost_usd: float | None = None,
        retries: int = 0,
        handoff_to: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        workflow = self.get(workflow_id)
        if workflow["status"] == "paused":
            raise WorkflowPaused(
                f"workflow {workflow_id} is paused: {workflow['pause_reason']}",
                hint="Resolve the pause (an approval may be required) before recording more steps.",
            )
        if workflow["status"] != "running":
            raise ConflictError(f"workflow {workflow_id} is {workflow['status']}")
        if outcome not in ("success", "failure", "blocked"):
            raise ValidationError("outcome must be success, failure or blocked")
        if not isinstance(action, str) or not action.strip() or len(action) > 200:
            raise ValidationError("action must be a non-empty string of at most 200 characters")
        if tokens is not None and (not isinstance(tokens, int) or tokens < 0):
            raise ValidationError("tokens must be a non-negative integer")
        if cost_usd is not None and (not isinstance(cost_usd, (int, float)) or cost_usd < 0):
            raise ValidationError("cost_usd must be a non-negative number")
        if cost_usd is not None:
            import math

            if not math.isfinite(float(cost_usd)):
                raise ValidationError("cost_usd must be finite")
        if handoff_to is not None:
            validate_actor(handoff_to)
        detail = detail or {}
        if len(json.dumps(detail, sort_keys=True)) > 32 * 1024:
            raise ValidationError("event detail exceeds 32 KiB")
        key = action_key or digest({"action": action, "detail": detail})[:24]

        with self.db.read() as conn:
            last = conn.execute(
                "SELECT chain FROM workflow_events WHERE workflow_id = ? ORDER BY id DESC LIMIT 1",
                (workflow_id,),
            ).fetchone()
            totals = conn.execute(
                "SELECT COALESCE(SUM(tokens),0) AS tokens, COALESCE(SUM(cost_usd),0) AS cost, "
                "COUNT(*) AS steps, COALESCE(SUM(usage_supplied),0) AS usage_events "
                "FROM workflow_events WHERE workflow_id = ?",
                (workflow_id,),
            ).fetchone()
            recent = conn.execute(
                "SELECT action_key, outcome, agent FROM workflow_events "
                "WHERE workflow_id = ? ORDER BY id DESC LIMIT 50",
                (workflow_id,),
            ).fetchall()
        chain = json.loads(last["chain"]) if last and last["chain"] else []
        if handoff_to:
            chain = chain + [actor]
        elif not chain or chain[-1] != actor:
            chain = chain + [actor]
        event_chain = chain[-50:]

        totals_steps = int(totals["steps"]) + 1
        totals_tokens = int(totals["tokens"]) + (tokens or 0)
        totals_cost = float(totals["cost"]) + float(cost_usd or 0)
        usage_supplied = bool(totals["usage_events"]) or tokens is not None or cost_usd is not None
        budget = workflow["budget"]

        pause_reason = None
        pause_detail: dict[str, Any] = {}
        if handoff_to and self.config.monitoring.detect_agent_cycles:
            previous_chain = chain[:-1]
            if handoff_to in previous_chain:
                pause_reason = "agent_cycle"
                pause_detail = {"chain": chain, "repeated": handoff_to}
            elif len(chain) > self.config.monitoring.max_handoff_depth:
                pause_reason = "handoff_depth"
                pause_detail = {"chain": chain, "limit": self.config.monitoring.max_handoff_depth}
        if pause_reason is None:
            same = 0
            for row in recent:
                if row["action_key"] == key and row["agent"] == actor:
                    same += 1
                else:
                    break
            if same + 1 >= self.config.monitoring.max_repeated_actions:
                pause_reason = "repeated_actions"
                pause_detail = {"action_key": key, "count": same + 1, "action": action}
        if pause_reason is None:
            failures = sum(1 for row in recent if row["action_key"] == key and row["outcome"] == "failure")
            if outcome == "failure":
                failures += 1
            if failures > self.config.monitoring.max_retries:
                pause_reason = "retry_limit"
                pause_detail = {"action_key": key, "failures": failures, "limit": self.config.monitoring.max_retries}
        if pause_reason is None and age_seconds(workflow["started_at"]) > budget["max_duration_seconds"]:
            pause_reason = "duration_budget"
            pause_detail = {"limit_seconds": budget["max_duration_seconds"]}
        if pause_reason is None and totals_steps > budget["max_steps"]:
            pause_reason = "step_budget"
            pause_detail = {"steps": totals_steps, "limit": budget["max_steps"]}
        if pause_reason is None and usage_supplied and totals_tokens > budget["max_tokens"]:
            pause_reason = "token_budget"
            pause_detail = {"tokens": totals_tokens, "limit": budget["max_tokens"]}
        if pause_reason is None and usage_supplied and totals_cost > budget["max_cost_usd"]:
            pause_reason = "cost_budget"
            pause_detail = {"cost_usd": round(totals_cost, 6), "limit": budget["max_cost_usd"]}

        with self.db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO workflow_events
                    (workflow_id, ts, agent, action, action_key, outcome, detail,
                     tokens, cost_usd, usage_supplied, handoff_from, handoff_to, chain)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    workflow_id,
                    now_iso(),
                    actor,
                    action,
                    key,
                    outcome,
                    json.dumps(detail, sort_keys=True),
                    tokens or 0,
                    float(cost_usd or 0),
                    1 if (tokens is not None or cost_usd is not None) else 0,
                    chain[-2] if handoff_to and len(chain) >= 2 else None,
                    handoff_to,
                    json.dumps(event_chain),
                ),
            )
            event_id = cursor.lastrowid
            pause = None
            if pause_reason:
                pause = self._pause_conn(
                    conn,
                    workflow_id,
                    reason=pause_reason,
                    detail=pause_detail,
                    actor=actor,
                    event_id=event_id,
                )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="workflow.step",
                resource=f"workflow:{workflow_id}",
                outcome=outcome,
                payload={
                    "action": action[:200],
                    "action_key": key,
                    "tokens_supplied": tokens is not None,
                    "cost_supplied": cost_usd is not None,
                    "pause_reason": pause_reason,
                },
            )
        if pause and pause_reason:
            approval_id = self._create_resume_approval(workflow_id, actor, pause_reason)
            if approval_id:
                pause["approval_id"] = approval_id
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE workflow_pauses SET approval_id = ? WHERE id = ?",
                        (approval_id, pause["id"]),
                    )
        return {
            "event_id": event_id,
            "workflow_id": workflow_id,
            "paused": bool(pause_reason),
            "pause_reason": pause_reason,
            "pause_detail": pause_detail,
            "pause": pause,
            "totals": {
                "steps": totals_steps,
                "tokens": totals_tokens if usage_supplied else None,
                "cost_usd": round(totals_cost, 6) if usage_supplied else None,
                "usage_supplied": usage_supplied,
            },
        }
    def _pause_conn(
        self,
        conn: sqlite3.Connection,
        workflow_id: str,
        *,
        reason: str,
        detail: dict[str, Any],
        actor: str,
        event_id: int | None = None,
    ) -> dict[str, Any]:
        pause_id = new_id("pau")
        now = now_iso()
        conn.execute(
            "UPDATE workflows SET status = 'paused', paused_at = ?, pause_reason = ?, updated_at = ? "
            "WHERE id = ? AND status = 'running'",
            (now, reason, now, workflow_id),
        )
        conn.execute(
            "INSERT INTO workflow_pauses(id, workflow_id, reason, detail, event_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (pause_id, workflow_id, reason, json.dumps(detail, sort_keys=True), event_id, now),
        )
        approval_id = None
        self.audit.append(
            conn=conn,
            actor=actor,
            event_type="workflow.paused",
            resource=f"workflow:{workflow_id}",
            outcome="blocked",
            payload={"reason": reason, "detail": detail, "pause_id": pause_id},
        )
        return {"id": pause_id, "reason": reason, "detail": detail, "approval_id": approval_id}

    def _ensure_resume_approval(self, workflow_id: str, actor: str, approval_id: str | None, reason: str) -> dict[str, Any] | None:
        if not self.config.monitoring.require_approval_to_resume:
            return None
        if actor_kind(actor) == "human":
            return None
        return self.approvals.require_or_create(
            approval_id,
            operation=PAUSE_APPROVAL_OPERATION,
            params={"workflow_id": workflow_id, "reason": reason},
            resource=f"workflow:{workflow_id}",
            resource_version=1,
            requested_by=actor,
            summary=f"Resume workflow {workflow_id} after pause: {reason}",
        )

    def pause(self, workflow_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        validate_actor(actor)
        workflow = self.get(workflow_id)
        if workflow["status"] != "running":
            raise ConflictError(f"workflow is {workflow['status']}, not running")
        with self.db.transaction() as conn:
            pause = self._pause_conn(
                conn, workflow_id, reason="manual", detail={"reason": reason}, actor=actor
            )
        pause["approval_id"] = self._create_resume_approval(workflow_id, actor, "manual")
        return pause

    def _create_resume_approval(self, workflow_id: str, actor: str, reason: str) -> str | None:
        if not self.config.monitoring.require_approval_to_resume:
            return None
        record = self.approvals.create(
            operation=PAUSE_APPROVAL_OPERATION,
            params={"workflow_id": workflow_id, "reason": reason},
            resource=f"workflow:{workflow_id}",
            resource_version=1,
            summary=f"Resume workflow {workflow_id}: {reason}",
            requested_by=actor if is_agent(actor) else "system:monitor",
        )
        return record["id"]

    def resume(self, workflow_id: str, *, actor: str, approval_id: str | None = None) -> dict[str, Any]:
        validate_actor(actor)
        workflow = self.get(workflow_id)
        if workflow["status"] != "paused":
            raise ConflictError(f"workflow is {workflow['status']}, not paused")
        approval = self._ensure_resume_approval(
            workflow_id, actor, approval_id, workflow["pause_reason"] or "paused"
        )
        if approval:
            self.approvals.consume(approval["id"], actor=actor)
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE workflows SET status = 'running', paused_at = NULL, pause_reason = NULL, updated_at = ? "
                "WHERE id = ?",
                (now_iso(), workflow_id),
            )
            conn.execute(
                "UPDATE workflow_pauses SET resolved_at = ?, resolved_by = ?, approval_id = ? "
                "WHERE workflow_id = ? AND resolved_at IS NULL",
                (now_iso(), actor, approval["id"] if approval else None, workflow_id),
            )
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="workflow.resumed",
                resource=f"workflow:{workflow_id}",
                payload={"approval_id": approval["id"] if approval else None},
            )
        return self.get(workflow_id)

    # -- tool recording for replay ----------------------------------------
    def record_tool(
        self,
        workflow_id: str,
        *,
        actor: str,
        tool: str,
        request: Any,
        response: Any,
        status: str = "success",
        live: bool = False,
        lease_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        self.get(workflow_id)
        if lease_id is not None:
            from ..capabilities.manager import CapabilityManager

            CapabilityManager(self.config, self.db, self.audit).consume(
                lease_id, operation="tool.call", actor=actor
            )
        request_text = json.dumps(request, sort_keys=True, default=str)
        response_text = json.dumps(response, sort_keys=True, default=str)
        if len(request_text) > 64 * 1024 or len(response_text) > 64 * 1024:
            raise ValidationError("tool request/response exceeds 64 KiB")
        # Never persist credential material, even in recorded tool traffic.
        request_text = self.scanner.redact(request_text)
        response_text = self.scanner.redact(response_text)
        request_digest = digest({"request": request_text})
        with self.db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO tool_events
                    (workflow_id, ts, agent, tool, request, request_digest, response,
                     response_digest, status, live)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    workflow_id,
                    now_iso(),
                    actor,
                    tool[:120],
                    request_text,
                    request_digest,
                    response_text,
                    digest({"response": response_text}),
                    status,
                    1 if live else 0,
                ),
            )
            event_id = cursor.lastrowid
            self.audit.append(
                conn=conn,
                actor=actor,
                event_type="tool.recorded",
                resource=f"workflow:{workflow_id}",
                payload={
                    "tool": tool[:120],
                    "request_digest": request_digest,
                    "status": status,
                    "live": live,
                },
            )
        return {"id": event_id, "request_digest": request_digest}

    # -- status ------------------------------------------------------------
    def status(self, workflow_id: str) -> dict[str, Any]:
        workflow = self.get(workflow_id)
        with self.db.read() as conn:
            totals = conn.execute(
                "SELECT COUNT(*) AS steps, COALESCE(SUM(tokens),0) AS tokens, "
                "COALESCE(SUM(cost_usd),0) AS cost, COALESCE(SUM(usage_supplied),0) AS usage_events "
                "FROM workflow_events WHERE workflow_id = ?",
                (workflow_id,),
            ).fetchone()
            last_chain = conn.execute(
                "SELECT chain FROM workflow_events WHERE workflow_id = ? ORDER BY id DESC LIMIT 1",
                (workflow_id,),
            ).fetchone()
            pauses = conn.execute(
                "SELECT * FROM workflow_pauses WHERE workflow_id = ? ORDER BY created_at DESC LIMIT 5",
                (workflow_id,),
            ).fetchall()
        usage_supplied = bool(totals["usage_events"])
        budget = workflow["budget"]
        return {
            "workflow": workflow,
            "usage": {
                "steps": int(totals["steps"]),
                "tokens": int(totals["tokens"]) if usage_supplied else None,
                "cost_usd": round(float(totals["cost"]), 6) if usage_supplied else None,
                "usage_supplied": usage_supplied,
                "note": None
                if usage_supplied
                else "usage was not supplied by the integration; token/cost budgets are not being asserted",
            },
            "budget": budget,
            "remaining": {
                "steps": max(0, budget["max_steps"] - int(totals["steps"])),
                "tokens": max(0, budget["max_tokens"] - int(totals["tokens"])) if usage_supplied else None,
                "cost_usd": max(0.0, budget["max_cost_usd"] - float(totals["cost"])) if usage_supplied else None,
            },
            "elapsed_seconds": round(age_seconds(workflow["started_at"]), 3),
            "chain": json.loads(last_chain["chain"]) if last_chain else [],
            "pauses": [dict(row) for row in pauses],
        }

    def events(self, workflow_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM workflow_events WHERE workflow_id = ? ORDER BY id ASC LIMIT ?",
                (workflow_id, max(1, min(limit, 5000))),
            ).fetchall()
        result = []
        for row in rows:
            event = dict(row)
            event["detail"] = json.loads(event["detail"])
            event["chain"] = json.loads(event["chain"])
            result.append(event)
        return result
