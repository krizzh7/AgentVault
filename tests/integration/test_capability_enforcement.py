"""Real capability enforcement around the Linux sandbox."""

from __future__ import annotations

import threading
import time

import pytest

from agentvault.capabilities.manager import (
    CapabilityDenied,
    CapabilityManager,
    lease_binding,
)
from agentvault.errors import AuthorizationRequired


def _caps(env) -> CapabilityManager:
    return CapabilityManager(env.config, env.db, env.audit)


def _lease(env, *, operations=None, resources=None, tool_budget=10):
    caps = _caps(env)
    caps.register_agent(name="planner", registered_by="human:alice")
    return caps.issue(
        agent="planner",
        issued_by="human:alice",
        operations=operations or ["sandbox.run"],
        resources=resources or {},
        tool_budget=tool_budget,
        ttl_minutes=30,
    )


def test_sandbox_refuses_without_lease_when_required(env, sandbox):
    sandbox.config.capabilities.require_leases = True
    with pytest.raises(AuthorizationRequired):
        sandbox.run(["/usr/bin/python3", "-I", "-c", "print('no')"], actor="human:alice")


def test_sandbox_lease_limits_and_run_registry(env, sandbox):
    sandbox.config.capabilities.require_leases = True
    lease = _lease(env, resources={"memory_mb": 64, "timeout_seconds": 10})
    report = sandbox.run(
        ["/usr/bin/python3", "-I", "-c", "print('lease ok')"],
        actor="human:alice",
        lease_id=lease["id"],
    )
    assert report["lease_id"] == lease["id"]
    assert report["resources"]["memory_mb"] == 64
    assert report["resources"]["timeout_seconds"] == 10
    assert report["enforcement_verified"] is True
    run = _caps(env).get_run(report["run_id"])
    assert run["lease_id"] == lease["id"]
    assert run["status"] == "ok"


def test_expired_lease_cannot_launch(env, sandbox):
    sandbox.config.capabilities.require_leases = True
    lease = _lease(env)
    expired = dict(lease)
    expired["expires_at"] = "2000-01-01T00:00:00.000000Z"
    with env.db.transaction() as conn:
        conn.execute(
            "UPDATE capability_leases SET expires_at = ?, binding = ? WHERE id = ?",
            (expired["expires_at"], lease_binding(expired), lease["id"]),
        )
    with pytest.raises(CapabilityDenied):
        sandbox.run(
            ["/usr/bin/python3", "-I", "-c", "print('no')"],
            actor="human:alice",
            lease_id=lease["id"],
        )


def test_revocation_kills_live_sandbox(env, sandbox):
    sandbox.config.capabilities.require_leases = True
    lease = _lease(env, resources={"timeout_seconds": 60, "memory_mb": 64})
    caps = _caps(env)
    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            outcome["report"] = sandbox.run(
                ["/usr/bin/python3", "-I", "-c", "import time; time.sleep(30)"],
                actor="human:alice",
                lease_id=lease["id"],
            )
        except BaseException as exc:  # pragma: no cover - diagnostic
            outcome["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    run_id = None
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        runs = caps.list_runs(lease_id=lease["id"], status="running")
        if runs:
            run_id = runs[0]["id"]
            break
        time.sleep(0.1)
    assert run_id is not None, "sandbox run was never registered"

    started = time.monotonic()
    result = caps.revoke(lease["id"], actor="human:alice", reason="test revocation")
    assert run_id in result["runs_killed"]
    thread.join(timeout=15)
    assert not thread.is_alive(), "revocation did not terminate the sandbox"
    assert time.monotonic() - started < 15
    assert "error" not in outcome
    run = caps.get_run(run_id)
    assert run["status"] == "killed"
    assert run["finished_at"] is not None
