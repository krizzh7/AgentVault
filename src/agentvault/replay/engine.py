"""Deterministic, recorded-only workflow replay.

Replay never re-executes tools, network requests or production operations.
It reconstructs the timeline, verifies recorded tool traffic, and re-runs the
deterministic validation rules offline against recorded payloads. Divergence
is reported rather than hidden.
"""

from __future__ import annotations

import json
from typing import Any

from ..audit.chain import AuditLog
from ..config import Config
from ..errors import ConflictError, NotFoundError, UsageError
from ..storage.db import Database
from ..util.canonical import digest
from ..util.ids import new_id
from ..util.time import age_seconds, now_iso


class ReplayEngine:
    def __init__(
        self,
        config: Config,
        db: Database,
        audit: AuditLog,
        state: Any,
        memory: Any = None,
    ) -> None:
        self.config = config
        self.db = db
        self.audit = audit
        self.state = state
        self.memory = memory

    # -- data --------------------------------------------------------------
    def _workflow(self, workflow_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM workflows WHERE id = ?", (workflow_id,)).fetchone()
        if not row:
            raise NotFoundError(f"workflow not found: {workflow_id}")
        record = dict(row)
        record["budget"] = json.loads(record["budget"])
        record["meta"] = json.loads(record["meta"])
        return record

    def timeline(self, workflow_id: str) -> list[dict[str, Any]]:
        self._workflow(workflow_id)
        entries: list[dict[str, Any]] = []
        with self.db.read() as conn:
            steps = conn.execute(
                "SELECT id, ts, agent, action, outcome, detail, tokens, cost_usd, handoff_to "
                "FROM workflow_events WHERE workflow_id = ? ORDER BY id",
                (workflow_id,),
            ).fetchall()
            tools = conn.execute(
                "SELECT id, ts, agent, tool, status, request_digest, live "
                "FROM tool_events WHERE workflow_id = ? ORDER BY id",
                (workflow_id,),
            ).fetchall()
        for row in steps:
            entries.append(
                {
                    "source": "monitor",
                    "seq": int(row["id"]),
                    "ts": row["ts"],
                    "type": "step",
                    "agent": row["agent"],
                    "summary": row["action"],
                    "outcome": row["outcome"],
                    "detail": json.loads(row["detail"]),
                }
            )
        for row in tools:
            entries.append(
                {
                    "source": "tool",
                    "seq": int(row["id"]),
                    "ts": row["ts"],
                    "type": "tool",
                    "agent": row["agent"],
                    "summary": row["tool"],
                    "outcome": row["status"],
                    "detail": {"request_digest": row["request_digest"], "live": bool(row["live"])},
                }
            )
        for event in self.audit.events(
            limit=1000, resource=f"workflow:{workflow_id}", ascending=True
        ):
            entries.append(
                {
                    "source": "audit",
                    "seq": int(event["seq"]),
                    "ts": event["ts"],
                    "type": event["event_type"],
                    "agent": event["actor"],
                    "summary": event["event_type"],
                    "outcome": event["outcome"],
                    "detail": event["payload"],
                }
            )
        entries.sort(key=lambda item: (str(item["ts"]), item["source"], item["seq"]))
        return entries

    def failures(self, workflow_id: str) -> list[dict[str, Any]]:
        return [
            entry
            for entry in self.timeline(workflow_id)
            if entry.get("outcome") in ("failure", "blocked")
        ]

    def state_at(self, version: int) -> dict[str, Any]:
        doc = self.state.load_snapshot(version)
        return {
            "version": doc["state_version"],
            "integrity": doc["integrity"]["digest"],
            "locked": doc["locked"],
            "files": doc["files"],
            "decisions": doc["verified_decisions"],
            "claims": doc["unverified_claims"],
        }

    # -- replay ------------------------------------------------------------
    def replay(self, workflow_id: str, *, mode: str = "recorded") -> dict[str, Any]:
        if mode != "recorded":
            raise UsageError(
                "only recorded replay is supported",
                hint="AgentVault never re-executes external tools during replay.",
            )
        workflow = self._workflow(workflow_id)
        run_id = new_id("rpl")
        started = now_iso()
        with self.db.read() as conn:
            transactions = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM transactions WHERE workflow_id = ? ORDER BY created_at",
                    (workflow_id,),
                )
            ]
            tools = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM tool_events WHERE workflow_id = ? ORDER BY id", (workflow_id,)
                )
            ]
            steps = [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM workflow_events WHERE workflow_id = ? ORDER BY id",
                    (workflow_id,),
                )
            ]

        divergences: list[dict[str, Any]] = []
        validations: list[dict[str, Any]] = []
        for tx in transactions:
            try:
                payload = json.loads(tx["payload"])
            except (TypeError, ValueError):
                divergences.append({"transaction": tx["id"], "reason": "payload is not valid JSON"})
                continue
            if tx["kind"] != "memory.create":
                continue
            recorded_checks = json.loads(tx["checks"]) if tx["checks"] else []
            recorded_blocking = sorted(
                check["name"]
                for check in recorded_checks
                if check.get("blocking") and not check.get("ok")
            )
            entry: dict[str, Any] = {
                "transaction_id": tx["id"],
                "memory_id": payload.get("memory_id"),
                "recorded_status": tx["status"],
                "recorded_blocking": recorded_blocking,
                "live_execution": False,
            }
            if self.memory is not None:
                recomputed = self.memory.revalidate_payload(payload)
                entry["recomputed_blocking"] = sorted(recomputed["blocking"])
                entry["recomputed_eligible_for"] = recomputed["eligible_for"]
                entry["stable"] = sorted(recomputed["blocking"]) == recorded_blocking
                if not entry["stable"]:
                    entry["note"] = (
                        "validation result differs under the current policy or offline evidence mode"
                    )
                    divergences.append(
                        {
                            "transaction": tx["id"],
                            "reason": "validation decision changed",
                            "recorded": recorded_blocking,
                            "recomputed": sorted(recomputed["blocking"]),
                        }
                    )
            validations.append(entry)

        tools_replayed = 0
        tool_problems: list[dict[str, Any]] = []
        for tool in tools:
            expected_request = tool["request_digest"]
            actual_request = digest({"request": tool["request"]})
            expected_response = tool["response_digest"]
            actual_response = digest({"response": tool["response"]})
            if expected_request != actual_request or expected_response != actual_response:
                tool_problems.append({"tool_event": tool["id"], "reason": "recorded digest mismatch"})
                divergences.append(
                    {"tool_event": tool["id"], "reason": "recorded request/response was modified"}
                )
                continue
            tools_replayed += 1

        failures = [
            {
                "type": "workflow_step",
                "agent": row["agent"],
                "action": row["action"],
                "outcome": row["outcome"],
            }
            for row in steps
            if row["outcome"] in ("failure", "blocked")
        ]
        failure_events = self.failures(workflow_id)

        status = "ok" if not divergences and not tool_problems else "diverged"
        report = {
            "run_id": run_id,
            "mode": "recorded",
            "live_execution": False,
            "workflow_id": workflow_id,
            "workflow_status": workflow["status"],
            "started_at": started,
            "finished_at": now_iso(),
            "elapsed_seconds": round(age_seconds(workflow["started_at"]), 3),
            "steps": len(steps),
            "tool_calls": len(tools),
            "tools_replayed": tools_replayed,
            "tool_problems": tool_problems,
            "transactions": len(transactions),
            "validations": validations,
            "failures": failures,
            "failure_events": failure_events[:50],
            "divergences": divergences,
            "status": status,
            "notes": [
                "No tool, network request or production operation was executed.",
                "Recorded responses are replayed from the local database only.",
                "Validation replay uses offline evidence mode for determinism.",
            ],
        }
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO replay_runs(id, workflow_id, mode, started_at, finished_at, status, report) "
                "VALUES (?, ?, 'recorded', ?, ?, ?, ?)",
                (
                    run_id,
                    workflow_id,
                    started,
                    report["finished_at"],
                    status,
                    json.dumps(report, sort_keys=True),
                ),
            )
            self.audit.append(
                conn=conn,
                actor="system:replay",
                event_type="replay.completed",
                resource=f"workflow:{workflow_id}",
                outcome="success" if status == "ok" else "failure",
                payload={
                    "run_id": run_id,
                    "mode": "recorded",
                    "steps": len(steps),
                    "tools_replayed": tools_replayed,
                    "divergences": len(divergences),
                },
            )
        return report

    def compare(self, left: str, right: str) -> dict[str, Any]:
        def metrics(workflow_id: str) -> dict[str, Any]:
            workflow = self._workflow(workflow_id)
            with self.db.read() as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS steps, "
                    "COALESCE(SUM(CASE WHEN outcome IN ('failure','blocked') THEN 1 ELSE 0 END),0) AS failures, "
                    "COALESCE(SUM(tokens),0) AS tokens, COALESCE(SUM(cost_usd),0) AS cost, "
                    "COALESCE(SUM(usage_supplied),0) AS usage_events "
                    "FROM workflow_events WHERE workflow_id = ?",
                    (workflow_id,),
                ).fetchone()
                pauses = conn.execute(
                    "SELECT COUNT(*) AS n FROM workflow_pauses WHERE workflow_id = ?",
                    (workflow_id,),
                ).fetchone()["n"]
                tools = conn.execute(
                    "SELECT COUNT(*) AS n FROM tool_events WHERE workflow_id = ?", (workflow_id,)
                ).fetchone()["n"]
            usage = bool(row["usage_events"])
            return {
                "workflow_id": workflow_id,
                "status": workflow["status"],
                "steps": int(row["steps"]),
                "failures": int(row["failures"]),
                "pauses": int(pauses),
                "tool_calls": int(tools),
                "tokens": int(row["tokens"]) if usage else None,
                "cost_usd": round(float(row["cost"]), 6) if usage else None,
                "usage_supplied": usage,
            }

        left_metrics = metrics(left)
        right_metrics = metrics(right)
        delta = {
            key: right_metrics[key] - left_metrics[key]
            for key in ("steps", "failures", "pauses", "tool_calls")
        }
        return {"left": left_metrics, "right": right_metrics, "delta": delta}

    def runs(self, workflow_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM replay_runs"
        params: tuple[Any, ...] = ()
        if workflow_id:
            query += " WHERE workflow_id = ?"
            params = (workflow_id,)
        query += " ORDER BY started_at DESC LIMIT 100"
        with self.db.read() as conn:
            rows = conn.execute(query, params).fetchall()
        result = []
        for row in rows:
            record = dict(row)
            record["report"] = json.loads(record["report"])
            result.append(record)
        return result
