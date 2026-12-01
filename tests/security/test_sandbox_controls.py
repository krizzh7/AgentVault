"""Direct verification of kernel resource limits that back the sandbox."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentvault.sandbox.cgroups import CgroupSandbox
from agentvault.sandbox.policy import build_plan, load_policy

pytestmark = pytest.mark.security


def test_cgroup_memory_max_kills_an_over_limit_process(env, tmp_path):
    if os.geteuid() != 0:
        pytest.skip("cgroup v2 limit tests require root")
    policy_file = tmp_path / "cgroup.toml"
    policy_file.write_text(
        "[resources]\nmemory_mb = 32\npids = 32\n", encoding="utf-8"
    )
    policy = load_policy(env.config, profile="strict", policy_file=str(policy_file))
    plan = build_plan(
        env.config, policy, ["/usr/bin/python3", "-I", "-c", "pass"]
    )
    cgroup = CgroupSandbox(plan)
    try:
        limits = cgroup.prepare()
        assert limits["readback"]["memory.max"] == str(32 * 1024 * 1024)
        code = (
            "x = bytearray(128 * 1024 * 1024)\n"
            "for i in range(0, len(x), 4096):\n"
            "    x[i] = 1\n"
            "print('SURVIVED')\n"
        )
        process = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=cgroup.place_preexec(),
        )
        stdout, _ = process.communicate(timeout=30)
        stats = cgroup.stats()
        assert process.returncode != 0
        assert b"SURVIVED" not in stdout
        assert stats["oom_killed"] is True
        assert stats["memory_peak_bytes"] is not None
        assert stats["memory_peak_bytes"] <= 32 * 1024 * 1024
    finally:
        cgroup.cleanup()
    assert cgroup.path is None


def test_cgroup_pids_max_is_applied(env, tmp_path):
    if os.geteuid() != 0:
        pytest.skip("cgroup v2 limit tests require root")
    policy_file = tmp_path / "pids.toml"
    policy_file.write_text("[resources]\npids = 7\n", encoding="utf-8")
    policy = load_policy(env.config, profile="strict", policy_file=str(policy_file))
    plan = build_plan(
        env.config, policy, ["/usr/bin/python3", "-I", "-c", "pass"]
    )
    cgroup = CgroupSandbox(plan)
    try:
        limits = cgroup.prepare()
        assert limits["readback"]["pids.max"] == "7"
    finally:
        cgroup.cleanup()
