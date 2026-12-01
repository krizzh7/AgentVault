"""Two-phase transactions, approval gates, workflow budgets and replay."""

from __future__ import annotations

import pytest

from agentvault.errors import (
    ApprovalInvalid,
    AuthorizationRequired,
    ConflictError,
    ValidationError,
    WorkflowPaused,
)


def test_transaction_full_lifecycle(env):
    tx = env.transactions.propose(
        kind="state.mutate",
        payload={"field": "value"},
        requested_by="agent:planner",
    )
    assert tx["status"] == "proposed"
    assert env.transactions.list()[0]["id"] == tx["id"]

    validated = env.transactions.validate(
        tx["id"], actor="agent:planner", checks=[{"name": "ok", "ok": True}], ok=True
    )
    assert validated["status"] == "validated"

    authorized = env.transactions.authorize(tx["id"], approval_id=None)
    assert authorized["status"] == "authorized"

    committed = env.transactions.commit(
        tx["id"], actor="agent:planner", apply=lambda conn, record: {"applied": True}
    )
    assert committed["status"] == "committed"
    assert committed["applied"] == {"applied": True}


def test_transaction_rejects_unvalidated_commit(env):
    tx = env.transactions.propose(
        kind="state.mutate", payload={"field": "value"}, requested_by="agent:planner"
    )
    with pytest.raises(ConflictError):
        env.transactions.commit(
            tx["id"], actor="agent:planner", apply=lambda conn, record: {}
        )


def test_transaction_cannot_commit_if_state_changed(env):
    tx = env.transactions.propose(
        kind="state.mutate", payload={"field": "value"}, requested_by="agent:planner"
    )
    env.transactions.validate(
        tx["id"], actor="agent:planner", checks=[{"name": "ok", "ok": True}], ok=True
    )
    target = env.root / "a.txt"
    target.write_text("x", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="intervening change", paths=["a.txt"])
    with pytest.raises(ConflictError):
        env.transactions.commit(
            tx["id"], actor="agent:planner", apply=lambda conn, record: {}
        )


def test_agent_cannot_commit_another_agents_transaction(env):
    tx = env.transactions.propose(
        kind="state.mutate", payload={"field": "value"}, requested_by="agent:planner"
    )
    env.transactions.validate(
        tx["id"], actor="agent:planner", checks=[{"name": "ok", "ok": True}], ok=True
    )
    with pytest.raises(ValidationError):
        env.transactions.commit(
            tx["id"], actor="agent:executor", apply=lambda conn, record: {}
        )


def test_approvals_require_human_and_are_binding(env):
    approval = env.approvals.create(
        operation="state.lock",
        params={"path": "src/deploy.py"},
        resource="project:test",
        resource_version=1,
        summary="Allow protected change",
        requested_by="agent:planner",
    )
    with pytest.raises(ApprovalInvalid):
        env.approvals.approve(approval["id"], actor="agent:planner")
    approved = env.approvals.approve(approval["id"], actor="human:alice")
    assert approved["status"] == "approved"
    assert approved["decided_by"] == "human:alice"

    with pytest.raises(ApprovalInvalid):
        env.approvals.verify_for_use(
            approval["id"],
            operation="state.lock",
            params={"path": "src/other.py"},
            resource="project:test",
            resource_version=1,
        )

    env.approvals.consume(approval["id"], actor="agent:planner")
    with pytest.raises(ApprovalInvalid):
        env.approvals.verify_for_use(
            approval["id"],
            operation="state.lock",
            params={"path": "src/deploy.py"},
            resource="project:test",
            resource_version=1,
        )


def test_workflow_repeated_action_pauses(env):
    workflow = env.monitor.start(actor="agent:planner", name="loop")
    result = None
    with pytest.raises(WorkflowPaused):
        for _ in range(10):
            result = env.monitor.record(
                workflow["id"],
                actor="agent:planner",
                action="poll",
                action_key="poll",
            )
    assert result["paused"] is True
    assert result["pause_reason"] == "repeated_actions"
    assert env.monitor.get(workflow["id"])["status"] == "paused"


def test_workflow_pause_requires_human_resume(env):
    workflow = env.monitor.start(actor="agent:planner", name="resume")
    env.monitor.pause(workflow["id"], actor="human:alice", reason="manual hold")
    with pytest.raises(AuthorizationRequired):
        env.monitor.resume(workflow["id"], actor="agent:planner")
    resumed = env.monitor.resume(workflow["id"], actor="human:alice")
    assert resumed["status"] == "running"


def test_workflow_resume_for_agent_creates_approval(env):
    workflow = env.monitor.start(actor="agent:planner", name="resume-approval")
    env.monitor.pause(workflow["id"], actor="human:alice", reason="manual hold")
    with pytest.raises(AuthorizationRequired) as caught:
        env.monitor.resume(workflow["id"], actor="agent:planner")
    approval_id = caught.value.approval_id
    assert approval_id
    env.approvals.approve(approval_id, actor="human:alice")
    resumed = env.monitor.resume(
        workflow["id"], actor="agent:planner", approval_id=approval_id
    )
    assert resumed["status"] == "running"


def test_workflow_step_budget_pauses(env):
    workflow = env.monitor.start(
        actor="agent:planner", name="budget", budget={"max_steps": 2}
    )
    first = env.monitor.record(workflow["id"], actor="agent:planner", action="one")
    assert first["paused"] is False
    second = env.monitor.record(workflow["id"], actor="agent:planner", action="two")
    assert second["paused"] is False
    third = env.monitor.record(workflow["id"], actor="agent:planner", action="three")
    assert third["paused"] is True
    assert third["pause_reason"] == "step_budget"


def test_workflow_token_budget_pauses(env):
    workflow = env.monitor.start(
        actor="agent:planner", name="tokens", budget={"max_tokens": 10}
    )
    env.monitor.record(workflow["id"], actor="agent:planner", action="one", tokens=4)
    result = env.monitor.record(
        workflow["id"], actor="agent:planner", action="two", tokens=10
    )
    assert result["paused"] is True
    assert result["pause_reason"] == "token_budget"


def test_workflow_handoff_cycle_pauses(env):
    workflow = env.monitor.start(actor="agent:researcher", name="cycle")
    env.monitor.record(
        workflow["id"],
        actor="agent:researcher",
        action="hand to planner",
        handoff_to="agent:planner",
    )
    result = env.monitor.record(
        workflow["id"],
        actor="agent:planner",
        action="hand back",
        handoff_to="agent:researcher",
    )
    assert result["paused"] is True
    assert result["pause_reason"] == "agent_cycle"


def test_recorded_replay_is_deterministic(env):
    workflow = env.monitor.start(actor="agent:planner", name="replay")
    env.monitor.record(workflow["id"], actor="agent:planner", action="step one")
    env.monitor.record(
        workflow["id"], actor="agent:planner", action="tool", detail={"input": 1}
    )
    env.monitor.record_tool(
        workflow["id"],
        actor="agent:planner",
        tool="search",
        request={"q": "agentvault"},
        response={"hits": 3},
    )
    report = env.replay.replay(workflow["id"], mode="recorded")
    assert report["status"] == "ok"
    assert report["live_execution"] is False
    assert report["tools_replayed"] == 1
    assert report["steps"] == 2
    assert env.replay.timeline(workflow["id"])
    assert env.replay.runs(workflow["id"])[0]["status"] == "ok"


def test_replay_refuses_live_mode(env):
    workflow = env.monitor.start(actor="agent:planner", name="live")
    with pytest.raises(Exception):
        env.replay.replay(workflow["id"], mode="live")


def test_tool_event_tampering_is_detected_by_replay(env):
    workflow = env.monitor.start(actor="agent:planner", name="tamper")
    event = env.monitor.record_tool(
        workflow["id"],
        actor="agent:planner",
        tool="search",
        request={"q": "a"},
        response={"hits": 1},
    )
    with env.db.transaction() as conn:
        conn.execute(
            "UPDATE tool_events SET response = ? WHERE id = ?",
            ('{"hits": 999}', event["id"]),
        )
    report = env.replay.replay(workflow["id"])
    assert report["status"] == "diverged"
    assert report["divergences"]
