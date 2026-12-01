"""End-to-end CLI tests: commands, JSON output and stable exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import cli, sandbox_ready

pytestmark = pytest.mark.e2e

requires_sandbox = pytest.mark.skipif(
    not sandbox_ready(), reason="real Linux sandbox controls are unavailable"
)


def test_init_status_and_verify(tmp_path):
    result = cli("init", "--root", str(tmp_path / "project"), "--name", "E2E")
    assert result.returncode == 0, result.stderr
    assert "initialised" in result.stdout

    project = tmp_path / "project"
    result = cli("status", "--json", cwd=project)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["project"]["name"] == "E2E"
    assert data["state"]["version"] == 1

    result = cli("state", "verify", "--json", cwd=project)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["ok"] is True

    result = cli("audit", "verify", "--json", cwd=project)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["ok"] is True


def test_state_lock_show_and_tamper_exit_code(tmp_path):
    project = tmp_path / "project"
    assert cli("init", "--root", str(project)).returncode == 0
    (project / "app.py").write_text("one\n", encoding="utf-8")
    result = cli(
        "state", "lock", "--reason", "baseline", "--path", "app.py", cwd=project
    )
    assert result.returncode == 0, result.stderr

    result = cli("state", "show", "--json", cwd=project)
    assert result.returncode == 0
    assert json.loads(result.stdout)["locked"] is True

    (project / "app.py").write_text("two\n", encoding="utf-8")
    result = cli("state", "verify", "--deep", cwd=project)
    assert result.returncode == 4
    assert "FAIL" in result.stdout


def test_memory_cli_lifecycle(tmp_path):
    project = tmp_path / "project"
    assert cli("init", "--root", str(project)).returncode == 0
    result = cli(
        "memory",
        "propose",
        "--actor",
        "agent:planner",
        "--subject",
        "Deploy window",
        "--content",
        "Deployments happen on Tuesdays.",
        "--evidence-declaration",
        "operations handbook",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    proposal = json.loads(result.stdout)

    result = cli(
        "memory",
        "validate",
        proposal["transaction_id"],
        "--actor",
        "agent:planner",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["validation"]["ok"] is True

    result = cli(
        "memory",
        "commit",
        proposal["transaction_id"],
        "--actor",
        "agent:planner",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    memory_id = proposal["memory_id"]

    result = cli(
        "memory",
        "promote",
        memory_id,
        "--to",
        "HUMAN_APPROVED",
        "--actor",
        "human:alice",
        "--reason",
        "reviewed",
        "--json",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["memory"]["trust"] == "HUMAN_APPROVED"

    result = cli(
        "memory", "consume", memory_id, "--actor", "agent:planner", "--json", cwd=project
    )
    assert result.returncode == 0, result.stderr


def test_cli_returns_authorization_exit_code(tmp_path):
    project = tmp_path / "project"
    assert cli("init", "--root", str(project)).returncode == 0
    (project / "src").mkdir()
    (project / "src" / "deploy.py").write_text("MODE='safe'\n", encoding="utf-8")
    assert (
        cli(
            "state", "lock", "--reason", "base", "--path", "src/deploy.py", cwd=project
        ).returncode
        == 0
    )
    (project / "src" / "deploy.py").write_text("MODE='prod'\n", encoding="utf-8")
    result = cli(
        "state",
        "lock",
        "--reason",
        "deploy",
        "--path",
        "src/deploy.py",
        "--actor",
        "agent:executor",
        "--json",
        cwd=project,
    )
    assert result.returncode == 3
    payload = json.loads(result.stdout)
    assert payload["error"] == "authorization_required"
    assert payload["details"]["approval_id"].startswith("apr_")


@requires_sandbox
def test_sandbox_doctor_and_preview(tmp_path):
    project = tmp_path / "project"
    assert cli("init", "--root", str(project)).returncode == 0
    result = cli("doctor", "--require-sandbox", cwd=project)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "READY" in result.stdout

    result = cli(
        "sandbox",
        "plan",
        "--",
        "/usr/bin/python3",
        "-c",
        "print(1)",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    assert "Digest" in result.stdout


@requires_sandbox
def test_sandbox_cli_rejects_agent_and_run_reports_verification(tmp_path):
    project = tmp_path / "project"
    assert cli("init", "--root", str(project)).returncode == 0
    result = cli(
        "sandbox",
        "run",
        "--actor",
        "agent:planner",
        "--",
        "/usr/bin/python3",
        "-c",
        "print('never')",
        cwd=project,
    )
    assert result.returncode == 3
    assert "agents may not invoke" in result.stderr

    result = cli(
        "sandbox",
        "run",
        "--json",
        "--",
        "/usr/bin/python3",
        "-c",
        "import os; print(os.getuid())",
        cwd=project,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["enforcement_verified"] is True
    assert str(report["identity"]["uid"]) in report["stdout"]


def test_unknown_project_returns_usage_error(tmp_path):
    result = cli("status", cwd=tmp_path)
    assert result.returncode == 2
    assert "no AgentVault project" in result.stderr
