"""CLI contracts for agent identities, capability leases and emergency controls."""

from __future__ import annotations

import json

import pytest

from tests.conftest import cli

pytestmark = pytest.mark.e2e


def _project(tmp_path):
    project = tmp_path / "project"
    assert cli("init", "--root", str(project)).returncode == 0
    return project


def test_agent_and_capability_lifecycle(tmp_path):
    project = _project(tmp_path)
    result = cli(
        "agent", "register", "planner", "--owner", "human:alice", "--json", cwd=project
    )
    assert result.returncode == 0, result.stderr
    agent = json.loads(result.stdout)["agent"]
    assert agent["actor"] == "agent:planner"

    result = cli(
        "capability",
        "issue",
        "--agent",
        "planner",
        "--operations",
        "sandbox.run,tool.call",
        "--tool-budget",
        "2",
        "--memory-mb",
        "64",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    lease = json.loads(result.stdout)["lease"]
    assert lease["tool_calls_remaining"] == 2

    result = cli(
        "capability",
        "consume",
        lease["id"],
        "--operation",
        "tool.call",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["remaining"] == 1

    result = cli(
        "capability",
        "verify",
        lease["id"],
        "--operation",
        "sandbox.run",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["lease"]["id"] == lease["id"]

    result = cli(
        "capability",
        "revoke",
        lease["id"],
        "--reason",
        "test cleanup",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["revoked"] == [lease["id"]]

    result = cli(
        "capability",
        "verify",
        lease["id"],
        "--operation",
        "tool.call",
        "--json",
        cwd=project,
    )
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "capability_denied"


def test_agents_cannot_issue_leases(tmp_path):
    project = _project(tmp_path)
    assert cli("agent", "register", "planner", cwd=project).returncode == 0
    result = cli(
        "capability",
        "issue",
        "--actor",
        "agent:planner",
        "--agent",
        "planner",
        "--operations",
        "tool.call",
        "--json",
        cwd=project,
    )
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "authorization_required"


def test_emergency_lockdown_blocks_leases(tmp_path):
    project = _project(tmp_path)
    assert cli("agent", "register", "planner", cwd=project).returncode == 0
    result = cli(
        "capability",
        "issue",
        "--agent",
        "planner",
        "--operations",
        "tool.call",
        "--json",
        cwd=project,
    )
    lease = json.loads(result.stdout)["lease"]

    result = cli(
        "emergency", "lockdown", "--reason", "incident", "--json", cwd=project
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["lockdown"]["active"] is True

    result = cli(
        "capability",
        "verify",
        lease["id"],
        "--operation",
        "tool.call",
        "--json",
        cwd=project,
    )
    assert result.returncode == 3
    assert json.loads(result.stdout)["error"] == "capability_denied"

    result = cli("emergency", "unlock", "--json", cwd=project)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["lockdown"]["active"] is False
