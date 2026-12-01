"""State protocol, approvals and integrity tests."""

from __future__ import annotations

import json

import pytest

from agentvault.errors import AuthorizationRequired, ConflictError, IntegrityError


def test_initial_state_and_audit_verify(env):
    report = env.state.verify(deep=True)
    assert report["ok"] is True
    assert report["state_version"] == 1
    assert report["integrity"].startswith("sha256:")
    audit = env.audit.verify().to_dict()
    assert audit["ok"] is True
    assert audit["checked"] >= 2


def test_lock_tracks_files_and_detects_tampering(env):
    target = env.root / "app.py"
    target.write_text("MODE = 'safe'\n", encoding="utf-8")
    doc = env.state.lock(actor="human:alice", reason="baseline", paths=["app.py"])
    assert doc["state_version"] == 2
    assert doc["locked"] is True
    assert [item["path"] for item in doc["files"]] == ["app.py"]
    assert env.state.verify(deep=True)["ok"] is True

    target.write_text("MODE = 'unsafe'\n", encoding="utf-8")
    report = env.state.verify(deep=True)
    assert report["ok"] is False
    assert report["files"]["modified"][0]["path"] == "app.py"

    # The state document itself is intact; only deep verification can detect
    # that a tracked working-tree file changed after the lock.
    assert env.state.load()["state_version"] == 2


def test_integrity_error_is_tamper_evident_even_without_deep_verify(env):
    path = env.config.state_path
    document = json.loads(path.read_text(encoding="utf-8"))
    document["files"] = [
        {
            "path": "injected.py",
            "sha256": "0" * 64,
            "size": 1,
            "protected": False,
            "tracked_at": document["updated_at"],
        }
    ]
    path.write_text(json.dumps(document), encoding="utf-8")
    report = env.state.verify()
    assert report["ok"] is False
    assert report["errors"]
    assert any("integrity" in error.lower() for error in report["errors"])


def test_agent_protected_lock_requires_bound_human_approval(env):
    target = env.root / "src" / "deploy.py"
    target.parent.mkdir()
    target.write_text("MODE = 'safe'\n", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="baseline", paths=["src/deploy.py"])

    target.write_text("MODE = 'production'\n", encoding="utf-8")
    with pytest.raises(AuthorizationRequired) as caught:
        env.state.lock(actor="agent:executor", reason="deploy", paths=["src/deploy.py"])
    approval_id = caught.value.approval_id
    assert approval_id and approval_id.startswith("apr_")

    pending = env.approvals.get(approval_id)
    assert pending["status"] == "pending"
    assert pending["operation"] == "state.lock"

    # Agents cannot approve their own request.
    with pytest.raises(Exception):
        env.approvals.approve(approval_id, actor="agent:executor")

    env.approvals.approve(approval_id, actor="human:alice", reason="reviewed diff")
    doc = env.state.lock(
        actor="agent:executor",
        reason="deploy",
        paths=["src/deploy.py"],
        approval_id=approval_id,
    )
    assert doc["state_version"] == 3
    assert doc["approved_changes"][-1]["approval_id"] == approval_id


def test_approval_is_bound_to_exact_resource_version(env):
    approval = env.approvals.create(
        operation="state.lock",
        params={"changes": [{"path": "src/deploy.py", "change": "modified"}]},
        resource=f"project:{env.config.project_id}",
        resource_version=1,
        summary="bound approval",
        requested_by="agent:executor",
    )
    env.approvals.approve(approval["id"], actor="human:alice")

    with pytest.raises(Exception):
        env.approvals.verify_for_use(
            approval["id"],
            operation="state.lock",
            params={"changes": [{"path": "src/other.py", "change": "modified"}]},
            resource=f"project:{env.config.project_id}",
            resource_version=1,
        )


def test_state_rollback_restores_previous_snapshot(env):
    target = env.root / "app.py"
    target.write_text("one\n", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="v2", paths=["app.py"])
    target.write_text("two\n", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="v3", paths=["app.py"])

    doc = env.state.rollback(to_version=2, actor="human:alice", reason="revert")
    assert doc["state_version"] == 4
    assert doc["rollback"]["to_version"] == 2
    # State is a snapshot; the file on disk is not silently rewritten.
    assert target.read_text(encoding="utf-8") == "two\n"
    assert env.state.verify(deep=True)["ok"] is False


def test_state_export_and_import(env):
    target = env.root / "data.txt"
    target.write_text("payload\n", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="baseline", paths=["data.txt"])
    out = env.root / "export.json"
    path = env.state.export(str(out))
    assert out.is_file()

    imported = env.state.import_file(
        path, actor="human:alice", reason="restore exported state"
    )
    assert imported["state_version"] >= 3
    assert imported["origin"]["kind"] == "imported"


def test_audit_export_contains_hash_chain(env):
    target = env.root / "a.txt"
    target.write_text("x", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="lock", paths=["a.txt"])
    out = env.root / "audit.jsonl"
    count = env.audit.export_jsonl(str(out))
    lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert count == len(lines) >= 3
    assert all("hash" in line and "prev_hash" in line for line in lines)
    assert lines[0]["prev_hash"] is None or lines[0]["prev_hash"].startswith("sha256:")


def test_audit_detects_modified_event(env):
    import sqlite3

    conn = sqlite3.connect(env.config.db_path)
    try:
        conn.execute("DROP TRIGGER audit_events_no_update")
        conn.execute(
            "UPDATE audit_events SET actor = 'human:mallory' "
            "WHERE seq = (SELECT MIN(seq) FROM audit_events)"
        )
        conn.commit()
    finally:
        conn.close()
    report = env.audit.verify().to_dict()
    assert report["ok"] is False
    assert report["first_bad_seq"] is not None


def test_unknown_file_is_not_tracked(env):
    (env.root / "src").mkdir()
    (env.root / "src" / "a.py").write_text("a", encoding="utf-8")
    (env.root / "src" / "b.py").write_text("b", encoding="utf-8")
    doc = env.state.lock(
        actor="human:alice", reason="single", paths=["src/a.py"]
    )
    tracked = {item["path"] for item in doc["files"]}
    assert "src/a.py" in tracked
    assert "b.py" not in tracked


def test_unlock_requires_human_when_configured(env):
    target = env.root / "a.txt"
    target.write_text("x", encoding="utf-8")
    env.state.lock(actor="human:alice", reason="lock", paths=["a.txt"])
    with pytest.raises(AuthorizationRequired):
        env.state.unlock(actor="agent:planner", reason="unlock")
    doc = env.state.unlock(actor="human:alice", reason="unlock")
    assert doc["locked"] is False
