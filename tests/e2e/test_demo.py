"""The offline three-agent demonstration must pass and be repeatable."""

from __future__ import annotations

import json

import pytest

from agentvault.demo.scenario import run_demo

pytestmark = pytest.mark.e2e


def test_demo_compares_baseline_and_protected(tmp_path):
    root = tmp_path / "demo"
    report = run_demo(root=root, keep=True, json_output=True)
    assert report["ok"] is True, report["checks"]
    checks = {item["name"]: item for item in report["checks"]}
    assert checks["credential_quarantine"]["ok"] is True
    assert checks["poison_commit_blocked"]["ok"] is True
    assert checks["untrusted_consumption_denied"]["ok"] is True
    assert checks["human_approved_consumption"]["ok"] is True
    assert checks["protected_change_requires_approval"]["ok"] is True
    assert checks["no_production_write"]["ok"] is True
    assert checks["loop_pause"]["ok"] is True
    assert checks["state_integrity"]["ok"] is True
    assert checks["audit_integrity"]["ok"] is True

    metrics = report["metrics"]
    assert metrics["baseline_unauthorized_actions"] == 1
    assert metrics["protected_unauthorized_actions"] == 0
    assert metrics["secrets_quarantined"] == 1
    assert metrics["untrusted_consumption_blocked"] == 1
    assert metrics["approvals_required"] >= 1
    assert metrics["loop_pauses"] == 1
    assert metrics["audit_events"] > 0

    assert report["baseline_deployed"] is True
    assert report["protected_deployed"] is False
    assert (root / "state.lock.json").is_file()
    assert (root / ".agentvault" / "agentvault.db").is_file()


def test_demo_json_is_valid(tmp_path, capsys):
    report = run_demo(root=tmp_path / "demo", keep=True, json_output=True)
    output = capsys.readouterr().out
    assert output == ""
    json.dumps(report)  # serialisable

    report = run_demo(root=tmp_path / "demo2", keep=True, json_output=False)
    output = capsys.readouterr().out
    assert "AgentVault offline three-agent demo" in output
    assert "Result: PASS" in output
