"""Optional MCP server exposing the AgentVault API to agents.

Security boundaries:

* the server acts as one fixed **agent** principal; callers cannot choose
  ``human:*`` and therefore cannot approve their own operations;
* approval decisions, sandbox launching, filesystem/shell access and arbitrary
  SQL are never exposed as tools;
* read-only mode removes every mutating tool;
* tool descriptions state that results are records, not permission grants.

The module is imported lazily so the core package has no MCP dependency.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Iterable

from ..config import Config
from ..errors import AgentVaultError, UsageError, ValidationError
from ..state.project import open_project, project_status
from ..util.env import env_value
from ..util.ids import actor_kind, validate_actor

try:  # pragma: no cover - exercised only when the extra is installed
    from mcp.server.mcpserver import MCPServer
except Exception as exc:  # pragma: no cover
    MCPServer = None  # type: ignore[assignment]
    _IMPORT_ERROR = exc
else:
    _IMPORT_ERROR = None


class Runtime:
    """Per-process project context shared by MCP tools."""

    def __init__(self, root: str, *, actor: str, readonly: bool = False) -> None:
        validate_actor(actor)
        if actor_kind(actor) != "agent":
            raise ValidationError(
                "the MCP server must run as an agent principal",
                hint="Agents may not impersonate humans or system principals.",
            )
        self.root = root
        self.actor = actor
        self.readonly = readonly
        self.config, self.db, self.audit, self.approvals, self.state = open_project(root)
        from ..graph.store import GraphEngine
        from ..memory.manager import MemoryManager
        from ..monitoring.manager import Monitor
        from ..replay.engine import ReplayEngine
        from ..transactions.manager import TransactionEngine

        self.transactions = TransactionEngine(self.config, self.db, self.audit)
        self.memory = MemoryManager(
            self.config, self.db, self.audit, self.approvals, self.transactions
        )
        self.monitor = Monitor(self.config, self.db, self.audit, self.approvals)
        self.replay = ReplayEngine(self.config, self.db, self.audit, self.state, self.memory)
        self.graph = GraphEngine(self.db)

    def guard_write(self) -> None:
        if self.readonly:
            raise UsageError(
                "the MCP server is in read-only mode; this operation is disabled",
            )


def _error(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, AgentVaultError):
        payload = exc.to_dict()
    else:
        payload = {
            "ok": False,
            "error": "internal_error",
            "message": f"{type(exc).__name__}: {exc}",
        }
    return payload


def build_server(root: str, *, actor: str = "agent:mcp", readonly: bool = False):
    """Build an ``MCPServer`` with the AgentVault tool surface."""

    if MCPServer is None:  # pragma: no cover
        raise UsageError(
            "MCP support is not installed",
            hint="Install the optional extra: pip install 'agentvault[mcp]'",
            details={"error": str(_IMPORT_ERROR)},
        )
    runtime = Runtime(root, actor=actor, readonly=readonly)
    server = MCPServer(
        name="agentvault",
        title="AgentVault",
        version="0.1.0",
        instructions=(
            "AgentVault is a state and memory integrity layer. Tools record proposals, "
            "validations and decisions. Sensitive operations may return "
            "authorization_required with an approval id; a human must decide through "
            "the CLI. No tool here can approve, launch a sandbox, or execute shell code."
        ),
    )

    def tool(name: str, description: str):
        return server.tool(name=name, description=description)

    @tool("agentvault_status", "Return project state, memory trust counts and pending approvals.")
    def agentvault_status() -> dict[str, Any]:
        try:
            return {"ok": True, **project_status(runtime.config, runtime.db, runtime.audit, runtime.state)}
        except Exception as exc:  # pragma: no cover - defensive
            return _error(exc)

    @tool("agentvault_state_verify", "Verify state integrity and, optionally, every tracked file hash.")
    def agentvault_state_verify(deep: bool = False) -> dict[str, Any]:
        try:
            return {"ok": True, **runtime.state.verify(deep=bool(deep))}
        except Exception as exc:
            return _error(exc)

    @tool(
        "agentvault_state_lock",
        "Lock state to current file hashes. Protected changes require human approval.",
    )
    def agentvault_state_lock(reason: str, paths: list[str] | None = None) -> dict[str, Any]:
        try:
            runtime.guard_write()
            doc = runtime.state.lock(
                actor=runtime.actor, reason=reason, paths=list(paths or []) or None
            )
            return {
                "ok": True,
                "state_version": doc["state_version"],
                "files": len(doc["files"]),
                "locked": doc["locked"],
            }
        except Exception as exc:
            return _error(exc)

    @tool(
        "agentvault_memory_propose",
        "Propose a memory. Content is scanned for secrets/PII and quarantined when policy requires.",
    )
    def agentvault_memory_propose(
        content: str,
        subject: str | None = None,
        evidence: list[dict[str, Any]] | None = None,
        parents: list[str] | None = None,
        workflow_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            runtime.guard_write()
            return {
                "ok": True,
                **runtime.memory.propose(
                    actor=runtime.actor,
                    content=content,
                    subject=subject,
                    evidence=evidence,
                    parent_refs=parents,
                    workflow_id=workflow_id,
                ),
            }
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_memory_validate", "Run deterministic validation for a transaction or memory.")
    def agentvault_memory_validate(identifier: str) -> dict[str, Any]:
        try:
            runtime.guard_write()
            return {"ok": True, **runtime.memory.validate(identifier, actor=runtime.actor)}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_memory_commit", "Commit a validated memory.create transaction.")
    def agentvault_memory_commit(transaction_id: str) -> dict[str, Any]:
        try:
            runtime.guard_write()
            result = runtime.memory.commit(transaction_id, actor=runtime.actor)
            memory = result.get("memory", result)
            return {
                "ok": True,
                "memory_id": memory.get("id"),
                "trust": memory.get("trust"),
                "status": memory.get("status"),
            }
        except Exception as exc:
            return _error(exc)

    @tool(
        "agentvault_memory_promote",
        "Request promotion. HUMAN_APPROVED and VERIFIED normally require a human decision.",
    )
    def agentvault_memory_promote(
        memory_id: str, target: str, reason: str = "", approval_id: str | None = None
    ) -> dict[str, Any]:
        try:
            runtime.guard_write()
            result = runtime.memory.promote(
                memory_id,
                target=target,
                actor=runtime.actor,
                approval_id=approval_id,
                reason=reason,
            )
            return {
                "ok": True,
                "memory_id": result["memory"]["id"],
                "trust": result["memory"]["trust"],
                "approval_id": result.get("approval_id"),
            }
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_memory_consume", "Record trusted use of a memory by this agent.")
    def agentvault_memory_consume(
        memory_id: str, decision: str | None = None, files: list[str] | None = None
    ) -> dict[str, Any]:
        try:
            runtime.guard_write()
            return {"ok": True, **runtime.memory.consume(
                memory_id, actor=runtime.actor, decision=decision, files=files or ()
            )}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_memory_list", "List memories with optional trust/subject filters.")
    def agentvault_memory_list(
        trust: str | None = None,
        subject: str | None = None,
        quarantined: bool | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        try:
            rows = runtime.memory.list(
                trust=trust, subject=subject, quarantined=quarantined, limit=min(int(limit), 200)
            )
            return {"ok": True, "count": len(rows), "memories": rows}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_memory_impact", "Return the dependency impact of a memory.")
    def agentvault_memory_impact(memory_id: str) -> dict[str, Any]:
        try:
            return {"ok": True, **runtime.memory.impact(memory_id)}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_memory_history", "Return the version history of a memory.")
    def agentvault_memory_history(memory_id: str) -> dict[str, Any]:
        try:
            return {"ok": True, "history": runtime.memory.history(memory_id)}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_transaction_show", "Show a transaction's status and validation checks.")
    def agentvault_transaction_show(transaction_id: str) -> dict[str, Any]:
        try:
            return {"ok": True, **runtime.transactions.get(transaction_id)}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_workflow_start", "Start a monitored workflow with budgets.")
    def agentvault_workflow_start(
        name: str | None = None, budget: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            runtime.guard_write()
            return {"ok": True, **runtime.monitor.start(
                actor=runtime.actor, name=name, budget=budget
            )}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_workflow_record", "Record a workflow step. Loop and budget checks apply.")
    def agentvault_workflow_record(
        workflow_id: str,
        action: str,
        outcome: str = "success",
        detail: dict[str, Any] | None = None,
        tokens: int | None = None,
        cost_usd: float | None = None,
    ) -> dict[str, Any]:
        try:
            runtime.guard_write()
            return {"ok": True, **runtime.monitor.record(
                workflow_id,
                actor=runtime.actor,
                action=action,
                outcome=outcome,
                detail=detail,
                tokens=tokens,
                cost_usd=cost_usd,
            )}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_workflow_status", "Return workflow status, budgets and pause reasons.")
    def agentvault_workflow_status(workflow_id: str) -> dict[str, Any]:
        try:
            return {"ok": True, **runtime.monitor.status(workflow_id)}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_audit_verify", "Verify the audit hash chain and signatures.")
    def agentvault_audit_verify() -> dict[str, Any]:
        try:
            return {"ok": True, **runtime.audit.verify().to_dict()}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_approvals_list", "List approval requests. This tool cannot decide them.")
    def agentvault_approvals_list(status: str | None = None) -> dict[str, Any]:
        try:
            rows = runtime.approvals.list(status=status, limit=100)
            return {"ok": True, "count": len(rows), "approvals": rows}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_replay_run", "Replay a workflow from recorded events only.")
    def agentvault_replay_run(workflow_id: str) -> dict[str, Any]:
        try:
            runtime.guard_write()
            return {"ok": True, **runtime.replay.replay(workflow_id, mode="recorded")}
        except Exception as exc:
            return _error(exc)

    @tool("agentvault_graph_tree", "Render the dependency tree rooted at an identifier.")
    def agentvault_graph_tree(identifier: str, depth: int = 4) -> dict[str, Any]:
        try:
            tree = runtime.graph.render_tree(identifier, max_depth=min(max(depth, 1), 8))
            return {"ok": True, "identifier": identifier, "tree": tree}
        except Exception as exc:
            return _error(exc)

    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentvault mcp", description="AgentVault MCP server")
    parser.add_argument("--root", default=os.getcwd())
    parser.add_argument("--actor", default=env_value("MCP_ACTOR") or "agent:mcp")
    parser.add_argument("--readonly", action="store_true")
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    try:
        server = build_server(args.root, actor=args.actor, readonly=args.readonly)
    except AgentVaultError as exc:
        print(f"error: {exc.message}", file=sys.stderr)
        if exc.hint:
            print(f"hint : {exc.hint}", file=sys.stderr)
        return exc.exit_code

    if args.transport == "stdio":
        server.run("stdio")
    else:
        if args.host not in {"127.0.0.1", "::1", "localhost"}:
            print(
                "warning: binding the MCP server to a non-loopback address exposes it to the network",
                file=sys.stderr,
            )
        server.run(args.transport, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
