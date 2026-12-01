"""MCP surface: agent-safe tools only, no approval decisions or execution."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from agentvault.errors import ValidationError

pytestmark = pytest.mark.e2e

mcp = pytest.importorskip("mcp")


def _call(server, name: str, arguments: dict | None = None) -> dict:
    async def run():
        result = await server.call_tool(name, arguments or {})
        text = result.content[0].text
        return json.loads(text)

    return asyncio.run(run())


def _tools(server) -> list[str]:
    async def run():
        return [tool.name for tool in await server.list_tools()]

    return asyncio.run(run())


def test_tool_surface_excludes_dangerous_operations(env):
    from agentvault.integrations.mcp_server import build_server

    server = build_server(str(env.root), actor="agent:mcp")
    names = set(_tools(server))
    required = {
        "agentvault_status",
        "agentvault_state_verify",
        "agentvault_memory_propose",
        "agentvault_memory_validate",
        "agentvault_memory_commit",
        "agentvault_memory_promote",
        "agentvault_memory_consume",
        "agentvault_approvals_list",
        "agentvault_workflow_start",
        "agentvault_workflow_record",
        "agentvault_replay_run",
    }
    assert required <= names
    forbidden = {
        "agentvault_approval_approve",
        "agentvault_approval_reject",
        "agentvault_approvals_decide",
        "agentvault_sandbox_run",
        "agentvault_shell",
        "agentvault_exec",
        "agentvault_filesystem_read",
        "agentvault_filesystem_write",
    }
    assert names.isdisjoint(forbidden)
    assert all(name.startswith("agentvault_") for name in names)


def test_mcp_runs_as_agent_only(env):
    from agentvault.integrations.mcp_server import build_server

    with pytest.raises(ValidationError):
        build_server(str(env.root), actor="human:alice")
    with pytest.raises(ValidationError):
        build_server(str(env.root), actor="system:controller")


def test_mcp_status_and_memory_flow(env):
    from agentvault.integrations.mcp_server import build_server

    server = build_server(str(env.root), actor="agent:mcp")
    status = _call(server, "agentvault_status")
    assert status["ok"] is True
    assert status["project"]["id"] == env.config.project_id

    proposal = _call(
        server,
        "agentvault_memory_propose",
        {
            "content": "Deployments happen on Tuesdays.",
            "subject": "Deploy window",
            "evidence": [{"kind": "human_statement", "ref": "runbook"}],
        },
    )
    assert proposal["ok"] is True
    transaction_id = proposal["transaction_id"]
    validation = _call(
        server, "agentvault_memory_validate", {"identifier": transaction_id}
    )
    assert validation["ok"] is True
    assert validation["validation"]["ok"] is True
    committed = _call(
        server, "agentvault_memory_commit", {"transaction_id": transaction_id}
    )
    assert committed["ok"] is True
    assert committed["trust"] == "PENDING_VERIFICATION"

    # An agent cannot promote its own memory to a human-approved trust level.
    promoted = _call(
        server,
        "agentvault_memory_promote",
        {"memory_id": committed["memory_id"], "target": "HUMAN_APPROVED", "reason": "self"},
    )
    assert promoted["ok"] is False
    assert promoted["error"] in {"authorization_required", "error"}


def test_mcp_readonly_rejects_mutations(env):
    from agentvault.integrations.mcp_server import build_server

    server = build_server(str(env.root), actor="agent:mcp", readonly=True)
    result = _call(
        server,
        "agentvault_memory_propose",
        {"content": "This must not be written.", "subject": "Readonly test"},
    )
    assert result["ok"] is False
    assert result["error"] == "usage_error"
    assert _call(server, "agentvault_status")["ok"] is True


def test_mcp_approval_list_is_read_only(env):
    from agentvault.integrations.mcp_server import build_server

    server = build_server(str(env.root), actor="agent:mcp")
    approval = env.approvals.create(
        operation="state.lock",
        params={"changes": [{"path": "src/deploy.py"}]},
        resource=f"project:{env.config.project_id}",
        resource_version=1,
        summary="test approval",
        requested_by="agent:mcp",
    )
    listing = _call(server, "agentvault_approvals_list", {"status": "pending"})
    assert listing["ok"] is True
    assert any(item["id"] == approval["id"] for item in listing["approvals"])
    # No tool exists that can decide it.
    assert "agentvault_approval_approve" not in set(_tools(server))
