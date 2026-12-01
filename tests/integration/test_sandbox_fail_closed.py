"""Fail-closed behaviour for plan, readiness and enforcement reporting.

These tests do not weaken the sandbox: they prove that a missing control or an
unbound status can never be reported as enforced.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentvault.errors import SandboxUnavailable, ValidationError
from agentvault.sandbox.capabilities import profile_readiness
from agentvault.sandbox.launcher import SandboxLauncher, seal_plan
from agentvault.sandbox.policy import build_plan, load_policy
from agentvault.util.canonical import digest

pytestmark = pytest.mark.e2e


def _caps(*, missing: str) -> dict:
    """A capability report with every control present except ``missing``."""

    controls = {
        "bubblewrap": {
            "available": True,
            "functional": True,
            "detail": "functional probe passed",
        },
        "user_namespaces": {"available": True, "detail": "ok"},
        "landlock": {"available": True, "abi": 7, "detail": "ABI 7"},
        "seccomp": {"available": True, "detail": "ok"},
        "cgroup_v2": {"available": True, "detail": "cgroup v2"},
        "network": {
            "available": True,
            "allowlist_available": True,
            "detail": "netns + nftables",
        },
        "dedicated_identity": {
            "available": True,
            "dedicated": True,
            "uid": 61000,
            "detail": "agentvault-agent uid=61000",
        },
    }
    if missing == "bubblewrap":
        controls["bubblewrap"] = {
            "available": False,
            "functional": False,
            "detail": "bwrap not installed",
        }
    elif missing == "landlock":
        controls["landlock"] = {"available": False, "abi": 0, "detail": "unsupported"}
    elif missing == "seccomp":
        controls["seccomp"] = {"available": False, "detail": "blocked"}
    elif missing == "cgroup_v2":
        controls["cgroup_v2"] = {"available": False, "detail": "not mounted"}
    elif missing == "identity":
        controls["dedicated_identity"] = {
            "available": False,
            "dedicated": False,
            "uid": None,
            "detail": "account missing",
        }
    elif missing == "network":
        controls["network"] = {
            "available": False,
            "allowlist_available": False,
            "detail": "nft missing",
        }
    return {"controls": controls}


@pytest.mark.parametrize(
    "missing,profile",
    [
        ("bubblewrap", "strict"),
        ("landlock", "strict"),
        ("seccomp", "strict"),
        ("cgroup_v2", "strict"),
        ("identity", "strict"),
        ("network", "networked"),
    ],
)
def test_each_required_control_blocks_readiness(env, missing, profile):
    policy = load_policy(env.config, profile=profile)
    readiness = profile_readiness(policy, _caps(missing=missing))
    assert readiness["ready"] is False
    assert readiness["missing"]
    assert "refusing to launch" in readiness["verdict"]


def test_unknown_policy_keys_are_rejected(env, tmp_path):
    policy_file = tmp_path / "sandbox.toml"
    policy_file.write_text("[resources]\nmemory_mb = 256\nmemory_gb = 1\n", encoding="utf-8")
    with pytest.raises(ValidationError) as excinfo:
        load_policy(env.config, profile="strict", policy_file=str(policy_file))
    assert "unknown keys" in str(excinfo.value)


def test_unrestricted_network_needs_policy_config_and_flag(env, tmp_path):
    policy_file = tmp_path / "unrestricted.toml"
    policy_file.write_text(
        '[network]\nmode = "unrestricted"\nallow_unrestricted = true\n', encoding="utf-8"
    )
    launcher = SandboxLauncher(env.config, env.db, env.audit)
    # The project config does not authorise unrestricted networking.
    with pytest.raises(SandboxUnavailable):
        launcher.preview(
            ["/usr/bin/python3", "-I", "-c", "pass"],
            policy_file=str(policy_file),
            allow_unrestricted_network=True,
        )


def test_plan_digest_detects_any_change(env):
    policy = load_policy(env.config, profile="strict")
    plan = build_plan(
        env.config, policy, ["/usr/bin/python3", "-I", "-c", "print(1)"]
    )
    seal_plan(plan)
    original = plan["plan_digest"]
    assert original == digest({k: v for k, v in plan.items() if k != "plan_digest"})

    plan["mounts"][0]["dest"] = "/mnt/escape"
    recomputed = digest({k: v for k, v in plan.items() if k != "plan_digest"})
    assert recomputed != original
    assert plan["plan_digest"] == original  # stale digest is detectable


def _status(plan: dict) -> dict:
    return {
        "ok": True,
        "run_id": plan["run_id"],
        "plan_digest": plan["plan_digest"],
        "identity": {"markers": "ok", "cap_eff": "0000000000000000", "no_new_privs": "1"},
        "landlock": {"enforced": True, "abi": 7},
        "seccomp": {"enforced": True, "denied": 42, "action": "errno"},
        "network": {"namespace_changed": True},
        "rlimits": {"cpu": [30, 30]},
    }


def test_status_must_be_bound_to_run_and_plan(env):
    policy = load_policy(env.config, profile="strict")
    plan = build_plan(
        env.config, policy, ["/usr/bin/python3", "-I", "-c", "print(1)"]
    )
    seal_plan(plan)
    launcher = SandboxLauncher(env.config, env.db, env.audit)

    good = launcher._enforcement_status(
        plan, _status(plan), exit_code=0, timed_out=False, spawn_error=None
    )
    assert good["verified"] is True

    wrong_run = _status(plan)
    wrong_run["run_id"] = "sbx_" + "0" * 16
    report = launcher._enforcement_status(
        plan, wrong_run, exit_code=0, timed_out=False, spawn_error=None
    )
    assert report["verified"] is False
    assert "jail_status" in report["problems"]

    wrong_digest = _status(plan)
    wrong_digest["plan_digest"] = "sha256:" + "0" * 64
    report = launcher._enforcement_status(
        plan, wrong_digest, exit_code=0, timed_out=False, spawn_error=None
    )
    assert report["verified"] is False
    assert "jail_status" in report["problems"]

    assert (
        launcher._enforcement_status(
            plan, None, exit_code=125, timed_out=False, spawn_error=None
        )["verified"]
        is False
    )


def test_failed_control_is_never_reported_as_verified(env):
    policy = load_policy(env.config, profile="strict")
    plan = build_plan(
        env.config, policy, ["/usr/bin/python3", "-I", "-c", "print(1)"]
    )
    seal_plan(plan)
    launcher = SandboxLauncher(env.config, env.db, env.audit)
    for key, value in (
        ("landlock", {"enforced": False, "abi": 7}),
        ("seccomp", {"enforced": False, "denied": 42, "action": "errno"}),
        ("network", {"namespace_changed": False}),
        ("rlimits", {}),
    ):
        status = _status(plan)
        status[key] = value
        report = launcher._enforcement_status(
            plan, status, exit_code=0, timed_out=False, spawn_error=None
        )
        assert report["verified"] is False, key


@pytest.mark.security
def test_real_run_writes_bound_status_without_argv(sandbox):
    report = sandbox.run(
        ["/usr/bin/python3", "-I", "-c", "print('bound')"], actor="human:root"
    )
    assert report["status"] == "ok"
    assert report["enforcement_verified"] is True
    status_path = Path(report["runtime_dir"]) / "status" / "status.json"
    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["ok"] is True
    assert status["run_id"] == report["run_id"]
    assert status["plan_digest"] == report["plan_digest"]
    assert status["stage"] == "pre-exec"
    assert status["uid"] == report["identity"]["uid"]
    text = status_path.read_text(encoding="utf-8")
    # The target argv must not be written where the sandboxed process can read it.
    assert "print('bound')" not in text


def test_documented_example_policy_parses(env):
    # The shipped example must actually load; documentation drift is a bug.
    example = Path(__file__).resolve().parents[2] / "examples" / "three_agent_demo" / "sandbox.toml"
    (env.root / "data" / "handbook").mkdir(parents=True)
    (env.root / "scratch").mkdir()
    policy = load_policy(env.config, policy_file=str(example))
    assert policy.profile == "networked"
    assert policy.network == "allowlist"
    assert policy.read == ["data/handbook"]
    assert policy.write == ["scratch"]
    assert policy.deny == ["credentials"]
    assert policy.seccomp_kill is False
