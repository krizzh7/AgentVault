"""Capability leases: issuance, attenuation, expiry, revocation and budgets."""

from __future__ import annotations

import concurrent.futures

import pytest

from agentvault.capabilities.manager import CapabilityDenied, CapabilityManager
from agentvault.errors import AuthorizationRequired, ConflictError, IntegrityError, ValidationError


@pytest.fixture
def caps(env):
    return CapabilityManager(env.config, env.db, env.audit)


def issue(caps, agent="planner", **overrides):
    params = {
        "agent": agent,
        "issued_by": "human:alice",
        "operations": ["sandbox.run", "tool.call"],
        "tool_budget": 10,
        "ttl_minutes": 30,
    }
    params.update(overrides)
    return caps.issue(**params)


def test_agent_registration_and_duplicate_conflict(caps):
    agent = caps.register_agent(name="Planner", registered_by="human:alice")
    assert agent["name"] == "planner"
    assert agent["actor"] == "agent:planner"
    assert agent["status"] == "active"
    with pytest.raises(ConflictError):
        caps.register_agent(name="planner", registered_by="human:alice")


def test_agents_cannot_register_or_issue(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    with pytest.raises(AuthorizationRequired):
        caps.register_agent(name="worker", registered_by="agent:planner")
    with pytest.raises(AuthorizationRequired):
        caps.issue(
            agent="planner",
            operations=["tool.call"],
            issued_by="agent:planner",
        )


def test_issue_and_verify_scope(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps)
    assert lease["status"] == "active"
    assert lease["tool_calls_remaining"] == 10
    assert caps.verify(lease["id"], operation="sandbox.run")["id"] == lease["id"]
    with pytest.raises(CapabilityDenied):
        caps.verify(lease["id"], operation="memory.write")


def test_expired_lease_fails_closed(caps, env):
    from agentvault.capabilities.manager import lease_binding

    caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps)
    expired = dict(lease)
    expired["expires_at"] = "2000-01-01T00:00:00.000000Z"
    with env.db.transaction() as conn:
        conn.execute(
            "UPDATE capability_leases SET expires_at = ?, binding = ? WHERE id = ?",
            (expired["expires_at"], lease_binding(expired), lease["id"]),
        )
    with pytest.raises(CapabilityDenied):
        caps.verify(lease["id"], operation="tool.call")
    assert caps.get(lease["id"])["status"] == "expired"


def test_tampered_binding_is_rejected(caps, env):
    caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps)
    with env.db.transaction() as conn:
        conn.execute(
            "UPDATE capability_leases SET operations = ? WHERE id = ?",
            ('["*"]', lease["id"]),
        )
    with pytest.raises(IntegrityError):
        caps.verify(lease["id"], operation="tool.call")


def test_delegation_is_strictly_attenuated(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    caps.register_agent(name="worker", registered_by="human:alice")
    parent = issue(
        caps,
        operations=["tool.call", "memory.read"],
        filesystem={"read": ["docs"], "write": ["src"]},
        network=["api.example:443"],
        resources={"memory_mb": 128},
        tool_budget=5,
        ttl_minutes=10,
    )
    child = caps.delegate(
        parent["id"],
        agent="worker",
        issued_by="human:alice",
        operations=["tool.call"],
        filesystem={"read": ["docs"], "write": ["src/sub"]},
        network=["api.example:443"],
        resources={"memory_mb": 64},
        tool_budget=3,
        ttl_minutes=120,
    )
    assert child["delegation_depth"] == 1
    assert child["expires_at"] <= parent["expires_at"]

    with pytest.raises(CapabilityDenied):
        caps.delegate(
            parent["id"],
            agent="worker",
            issued_by="human:alice",
            operations=["memory.write"],
            tool_budget=1,
        )
    with pytest.raises(CapabilityDenied):
        caps.delegate(
            parent["id"],
            agent="worker",
            issued_by="human:alice",
            operations=["tool.call"],
            filesystem={"write": ["/etc"]},
            tool_budget=1,
        )
    with pytest.raises(CapabilityDenied):
        caps.delegate(
            parent["id"],
            agent="worker",
            issued_by="human:alice",
            operations=["tool.call"],
            network=["evil.example:443"],
            tool_budget=1,
        )
    with pytest.raises(CapabilityDenied):
        caps.delegate(
            parent["id"],
            agent="worker",
            issued_by="human:alice",
            operations=["tool.call"],
            resources={"memory_mb": 512},
            tool_budget=1,
        )
    with pytest.raises(CapabilityDenied):
        caps.delegate(
            parent["id"],
            agent="worker",
            issued_by="human:alice",
            operations=["tool.call"],
            tool_budget=6,
        )


def test_delegation_depth_limit(caps, env):
    env.config.capabilities.max_delegation_depth = 1
    caps.register_agent(name="planner", registered_by="human:alice")
    caps.register_agent(name="worker", registered_by="human:alice")
    parent = issue(caps, operations=["tool.call"], tool_budget=5)
    child = caps.delegate(
        parent["id"],
        agent="worker",
        issued_by="human:alice",
        operations=["tool.call"],
        tool_budget=2,
    )
    with pytest.raises(CapabilityDenied):
        caps.delegate(
            child["id"],
            agent="worker",
            issued_by="human:alice",
            operations=["tool.call"],
            tool_budget=1,
        )


def test_child_budget_is_bounded_by_parent_remaining(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    caps.register_agent(name="worker", registered_by="human:alice")
    parent = issue(caps, operations=["tool.call"], tool_budget=3)
    caps.consume(parent["id"], operation="tool.call", actor="human:alice", amount=2)
    child = caps.delegate(
        parent["id"],
        agent="worker",
        issued_by="human:alice",
        operations=["tool.call"],
        tool_budget=1,
    )
    # Spending through the child also spends the parent's remaining budget.
    caps.consume(child["id"], operation="tool.call", actor="human:alice")
    with pytest.raises(CapabilityDenied):
        caps.consume(child["id"], operation="tool.call", actor="human:alice")
    assert caps.get(parent["id"])["tool_calls_used"] == 3


def test_revocation_cascades(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    caps.register_agent(name="worker", registered_by="human:alice")
    parent = issue(caps, operations=["tool.call"], tool_budget=5)
    child = caps.delegate(
        parent["id"],
        agent="worker",
        issued_by="human:alice",
        operations=["tool.call"],
        tool_budget=2,
    )
    grandchild = caps.delegate(
        child["id"],
        agent="worker",
        issued_by="human:alice",
        operations=["tool.call"],
        tool_budget=1,
    )
    result = caps.revoke(parent["id"], actor="human:alice", reason="incident")
    assert set(result["revoked"]) == {parent["id"], child["id"], grandchild["id"]}
    for lease in (parent, child, grandchild):
        assert caps.get(lease["id"])["status"] == "revoked"
        with pytest.raises(CapabilityDenied):
            caps.verify(lease["id"], operation="tool.call")


def test_disable_agent_revokes_leases(caps):
    agent = caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps)
    disabled = caps.disable_agent(agent["id"], disabled_by="human:alice", reason="retired")
    assert disabled["status"] == "disabled"
    assert lease["id"] in disabled["revoked_leases"]
    with pytest.raises(CapabilityDenied):
        caps.verify(lease["id"], operation="tool.call")


def test_agent_cannot_spend_another_agents_lease(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    caps.register_agent(name="worker", registered_by="human:alice")
    lease = issue(caps, agent="planner", operations=["tool.call"])
    with pytest.raises(CapabilityDenied):
        caps.consume(lease["id"], operation="tool.call", actor="agent:worker")
    caps.consume(lease["id"], operation="tool.call", actor="agent:planner")


def test_lockdown_denies_agents_and_issuance(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps)
    status = caps.lockdown(actor="human:alice", reason="malware suspected")
    assert status["lockdown"]["active"] is True
    with pytest.raises(CapabilityDenied):
        caps.verify(lease["id"], operation="tool.call")
    with pytest.raises(CapabilityDenied):
        issue(caps)
    with pytest.raises(AuthorizationRequired):
        caps.lockdown(actor="agent:planner", reason="nope")
    caps.unlock(actor="human:alice")
    assert caps.verify(lease["id"], operation="tool.call")["status"] == "active"


def test_tool_budget_is_atomic_under_concurrency(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps, operations=["tool.call"], tool_budget=5)
    successes = 0
    denials = 0
    lock = __import__("threading").Lock()

    def spend() -> None:
        nonlocal successes, denials
        try:
            caps.consume(lease["id"], operation="tool.call", actor="human:alice")
        except CapabilityDenied:
            with lock:
                denials += 1
        else:
            with lock:
                successes += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(lambda _: spend(), range(40)))

    assert successes == 5
    assert denials == 35
    assert caps.get(lease["id"])["tool_calls_used"] == 5


def test_invalid_lease_inputs(caps):
    caps.register_agent(name="planner", registered_by="human:alice")
    with pytest.raises(ValidationError):
        issue(caps, operations=[])
    with pytest.raises(ValidationError):
        issue(caps, operations=["Bad Operation"])
    with pytest.raises(ValidationError):
        issue(caps, tool_budget=-1)
    with pytest.raises(ValidationError):
        issue(caps, ttl_minutes=0)


def test_tool_recording_consumes_lease_budget(env):
    caps = CapabilityManager(env.config, env.db, env.audit)
    caps.register_agent(name="planner", registered_by="human:alice")
    lease = issue(caps, operations=["tool.call"], tool_budget=1)
    workflow = env.monitor.start(actor="agent:planner", name="tool-budget")
    env.monitor.record_tool(
        workflow["id"],
        actor="agent:planner",
        tool="search",
        request={"q": "x"},
        response={"ok": True},
        lease_id=lease["id"],
    )
    with pytest.raises(CapabilityDenied):
        env.monitor.record_tool(
            workflow["id"],
            actor="agent:planner",
            tool="search",
            request={"q": "x"},
            response={"ok": True},
            lease_id=lease["id"],
        )
