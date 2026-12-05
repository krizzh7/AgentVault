"""Shared fixtures for the AgentVault test suite."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agentvault.memory.manager import MemoryManager  # noqa: E402
from agentvault.monitoring.manager import Monitor  # noqa: E402
from agentvault.replay.engine import ReplayEngine  # noqa: E402
from agentvault.state.project import initialize_project  # noqa: E402
from agentvault.transactions.manager import TransactionEngine  # noqa: E402


@pytest.fixture
def project(tmp_path):
    return initialize_project(tmp_path / "project", name="Test Project")


@pytest.fixture
def env(project):
    config = project.config
    db = project.db
    audit = project.audit
    approvals = project.approvals
    state = project.state
    transactions = TransactionEngine(config, db, audit)
    memory = MemoryManager(config, db, audit, approvals, transactions)
    monitor = Monitor(config, db, audit, approvals)
    replay = ReplayEngine(config, db, audit, state, memory)
    return SimpleNamespace(
        project=project,
        root=project.root,
        config=config,
        db=db,
        audit=audit,
        approvals=approvals,
        state=state,
        transactions=transactions,
        memory=memory,
        monitor=monitor,
        replay=replay,
    )


def cli(*args: str, cwd: Path | None = None, env: dict[str, str] | None = None):
    environment = {
        **os.environ,
        "PYTHONPATH": str(SRC),
        "AGENTVAULT_ALLOW_INSECURE_KEYS": "1",
    }
    if env:
        environment.update(env)
    return subprocess.run(
        [sys.executable, "-m", "agentvault.cli", *args],
        cwd=str(cwd) if cwd else str(ROOT),
        env=environment,
        capture_output=True,
        text=True,
        timeout=180,
    )


def sandbox_capabilities() -> dict:
    from agentvault.sandbox.capabilities import detect_capabilities

    return detect_capabilities(identity="agentvault-agent")


def sandbox_ready() -> bool:
    if os.geteuid() != 0:
        return False
    caps = sandbox_capabilities()
    controls = caps["controls"]
    return bool(
        controls["bubblewrap"].get("functional")
        and controls["landlock"].get("available")
        and controls["seccomp"].get("available")
        and controls["cgroup_v2"].get("available")
        and controls["dedicated_identity"].get("available")
        and controls["dedicated_identity"].get("dedicated")
    )


@pytest.fixture(scope="session")
def linux_sandbox_available() -> bool:
    return sandbox_ready()


@pytest.fixture
def sandbox(env, linux_sandbox_available):
    if not linux_sandbox_available:  # pragma: no cover - depends on host
        pytest.skip("real Linux sandbox controls are not available on this host")
    from agentvault.sandbox.launcher import SandboxLauncher

    return SandboxLauncher(env.config, env.db, env.audit)


@pytest.fixture
def clean_tmp(tmp_path):
    path = tmp_path / "tmp-root"
    path.mkdir()
    return path
