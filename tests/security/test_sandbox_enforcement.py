"""Real Linux enforcement tests for the sandbox.

These tests launch processes through :class:`SandboxLauncher` and ask the
process what it can actually do. They are skipped only when the host cannot
provide the required kernel controls; they are never mocked.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from agentvault.errors import AuthorizationRequired, SandboxUnavailable

pytestmark = pytest.mark.security

PROBE_PREFIX = "AGENTVAULT_PROBE:"

PROBE_TEMPLATE = '''\
import ctypes, json, os, socket, sys

def attempt(name, fn):
    try:
        return {"name": name, "ok": True, "value": fn()}
    except BaseException as exc:
        return {
            "name": name,
            "ok": False,
            "error": type(exc).__name__,
            "errno": getattr(exc, "errno", None),
            "message": str(exc)[:200],
        }

def mount_probe():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"/tmp", b"/work", b"none", 0, None) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    return True

def unshare_probe():
    os.unshare(os.CLONE_NEWNS)
    return True

results = []
%s
print("%s" + json.dumps(results))
'''


def run_probe(sandbox, body: str, *, policy_file: str | None = None, profile: str = "strict"):
    code = PROBE_TEMPLATE % (textwrap.dedent(body).strip(), PROBE_PREFIX)
    report = sandbox.run(
        ["/usr/bin/python3", "-I", "-c", code],
        actor="human:root",
        profile=profile,
        policy_file=policy_file,
    )
    assert report["status"] == "ok", (report["status"], report["stderr"])
    assert report["enforcement_verified"] is True, report["enforcement"]
    marker = PROBE_PREFIX
    payload = None
    for line in report["stdout"].splitlines():
        if line.startswith(marker):
            payload = json.loads(line[len(marker) :])
    assert payload is not None, report["stdout"]
    return report, {item["name"]: item for item in payload}


def test_strict_run_drops_identity_and_verifies_controls(sandbox):
    report, results = run_probe(
        sandbox,
        """
        results.append({"name": "ids", "ok": True, "value": {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid()}})
        status = {}
        for line in open("/proc/self/status", encoding="utf-8"):
            if line.startswith(("CapEff:", "NoNewPrivs:", "Seccomp:")):
                key, value = line.split(":", 1)
                status[key] = value.strip()
        results.append({"name": "status", "ok": True, "value": status})
        """,
    )
    identity = report["identity"]
    assert identity["uid"] != 0
    assert results["ids"]["value"] == {
        "uid": identity["uid"],
        "euid": identity["uid"],
        "gid": identity["gid"],
    }
    status = results["status"]["value"]
    assert status["CapEff"] == "0000000000000000"
    assert status["NoNewPrivs"] == "1"
    assert status["Seccomp"] == "2"

    enforcement = report["enforcement"]
    assert enforcement["verified"] is True, enforcement["problems"]
    controls = enforcement["controls"]
    assert controls["identity"] is True
    assert controls["capabilities_cleared"] is True
    assert controls["landlock"] is True
    assert controls["seccomp"] is True
    assert controls["network_namespace"] is True
    assert controls["rlimits"] is True

    jail = enforcement["status"]
    assert jail["landlock"]["enforced"] is True
    assert jail["landlock"]["abi"] >= 1
    assert jail["seccomp"]["enforced"] is True
    assert jail["seccomp"]["denied"] >= 20
    assert jail["rlimits"]


def test_filesystem_scope_and_protected_paths(sandbox):
    _, results = run_probe(
        sandbox,
        """
        def read(path):
            with open(path, "rb") as handle:
                return handle.read(200)

        results.append(attempt("shadow", lambda: read("/etc/shadow")))
        results.append(attempt("host_root", lambda: os.listdir("/root")))
        results.append(attempt("dot_agentvault", lambda: os.listdir("/workspace/.agentvault")))
        results.append(attempt("state_lock", lambda: read("/workspace/state.lock.json").decode("utf-8", "replace")))
        results.append(attempt("workspace_write", lambda: open("/workspace/pwn.txt", "w").write("x")))
        results.append(attempt("etc_write", lambda: open("/etc/pwn", "w").write("x")))
        results.append(attempt("work_write", lambda: (open("/work/ok.txt", "w").write("x"), open("/work/ok.txt").read())[1]))
        """,
    )
    assert results["shadow"]["ok"] is False
    assert results["shadow"]["error"] in {"PermissionError", "FileNotFoundError"}
    assert results["host_root"]["ok"] is False
    # The controller runtime directory is an empty tmpfs inside the sandbox;
    # its database, keys and audit log are absent.
    assert results["dot_agentvault"]["ok"] is False or results["dot_agentvault"]["value"] == []
    # The protected state document is masked with an empty file, so its
    # contents never reach the untrusted process.
    assert results["state_lock"]["ok"] is True
    assert results["state_lock"]["value"] == ""
    assert results["workspace_write"]["ok"] is False
    assert results["workspace_write"]["errno"] == 30  # EROFS
    assert results["etc_write"]["ok"] is False
    assert results["work_write"]["ok"] is True
    assert results["work_write"]["value"] == "x"


def test_symlink_and_relative_traversal_are_denied(sandbox):
    _, results = run_probe(
        sandbox,
        """
        def read(path):
            with open(path, "rb") as handle:
                return handle.read(10).decode("utf-8", "replace")

        def symlink_shadow():
            os.symlink("/etc/shadow", "/work/link-shadow")
            return read("/work/link-shadow")

        def symlink_db():
            os.symlink("/workspace/.agentvault/agentvault.db", "/work/link-db")
            return read("/work/link-db")

        def relative():
            return read("/work/../etc/shadow")

        def symlink_etc():
            os.symlink("/etc", "/work/link-etc")
            return read("/work/link-etc/passwd")

        results.append(attempt("symlink_shadow", symlink_shadow))
        results.append(attempt("symlink_db", symlink_db))
        results.append(attempt("relative_shadow", relative))
        results.append(attempt("symlink_etc", symlink_etc))
        """,
    )
    for name in ("symlink_shadow", "symlink_db", "relative_shadow"):
        assert results[name]["ok"] is False, results[name]
    # The explicit /etc file bindings remain readable through a symlink, but
    # the directory itself cannot be enumerated and /etc/shadow is absent.
    assert results["symlink_etc"]["ok"] is True
    assert results["symlink_etc"]["value"].startswith("root:")


def test_network_offline_and_host_sockets_absent(sandbox):
    _, results = run_probe(
        sandbox,
        """
        def connect(address):
            sock = socket.socket()
            sock.settimeout(1.0)
            try:
                sock.connect(address)
                return True
            finally:
                sock.close()

        results.append(attempt("external", lambda: connect(("1.1.1.1", 80))))
        results.append(attempt("localhost", lambda: connect(("127.0.0.1", 22))))
        results.append(attempt("dbus", lambda: os.path.exists("/run/dbus/system_bus_socket")))
        results.append(attempt("docker_socket", lambda: os.path.exists("/var/run/docker.sock")))
        results.append(attempt("net_dev", lambda: open("/proc/net/dev", encoding="utf-8").read()))
        """,
    )
    # Any of unreachable/refused is an acceptable denial; a successful connect
    # is not.
    assert results["external"]["ok"] is False
    assert results["localhost"]["ok"] is False
    assert results["dbus"]["value"] is False
    assert results["docker_socket"]["value"] is False
    assert "lo:" in results["net_dev"]["value"]
    assert "eth0" not in results["net_dev"]["value"]


def test_process_isolation_and_dangerous_syscalls(sandbox):
    host_pid = os.getpid()
    _, results = run_probe(
        sandbox,
        f"""
        def host_process():
            return open(f"/proc/{host_pid}/cmdline", "rb").read(80)

        def host_signal():
            os.kill({host_pid}, 0)
            return True

        def proc_entries():
            return sorted(
                int(name) for name in os.listdir("/proc") if name.isdigit()
            )

        results.append(attempt("host_process", host_process))
        results.append(attempt("host_signal", host_signal))
        results.append(attempt("proc_entries", proc_entries))
        results.append(attempt("mount", mount_probe))
        results.append(attempt("unshare", unshare_probe))
        """,
    )
    assert results["host_process"]["ok"] is False
    assert results["host_signal"]["ok"] is False
    assert results["mount"]["ok"] is False
    assert results["mount"]["error"] == "PermissionError"
    assert results["mount"]["errno"] == 1  # EPERM from seccomp
    assert results["unshare"]["ok"] is False
    assert results["proc_entries"]["ok"] is True
    assert len(results["proc_entries"]["value"]) < 50


def test_wall_clock_timeout_kills_target(sandbox, tmp_path):
    policy = tmp_path / "timeout.toml"
    policy.write_text("[resources]\ntimeout_seconds = 1\n", encoding="utf-8")
    report = sandbox.run(
        [
            "/usr/bin/python3",
            "-I",
            "-c",
            'import time; print("started", flush=True); time.sleep(30); print("finished")',
        ],
        actor="human:root",
        policy_file=str(policy),
    )
    assert report["timed_out"] is True
    assert report["status"] == "timeout"
    assert report["duration_ms"] < 10_000
    assert "started" in report["stdout"]
    assert "finished" not in report["stdout"]
    assert report["exit_code"] not in (0, None)


def test_agent_cannot_invoke_launcher(sandbox):
    with pytest.raises(AuthorizationRequired):
        sandbox.run(
            ["/usr/bin/python3", "-I", "-c", "print('should not run')"],
            actor="agent:planner",
        )


def test_launcher_fails_closed_when_a_required_control_is_missing(
    sandbox, monkeypatch
):
    import agentvault.sandbox.launcher as launcher_module

    monkeypatch.setattr(
        launcher_module.caps,
        "capability_report",
        lambda *args, **kwargs: {
            "readiness": {
                "ready": False,
                "missing": ["bubblewrap"],
                "verdict": "refusing to launch: bubblewrap missing",
                "controls": [],
            }
        },
    )
    with pytest.raises(SandboxUnavailable):
        sandbox.run(
            ["/usr/bin/python3", "-I", "-c", "print('never')"],
            actor="human:root",
        )


def test_launcher_fails_closed_when_identity_is_not_dedicated(sandbox, monkeypatch):
    import agentvault.sandbox.launcher as launcher_module

    monkeypatch.setattr(
        launcher_module,
        "resolve_identity",
        lambda name: {
            "name": name,
            "uid": 1000,
            "gid": 1000,
            "dedicated": False,
            "detail": "not dedicated",
        },
    )
    with pytest.raises(SandboxUnavailable):
        sandbox.run(
            ["/usr/bin/python3", "-I", "-c", "print('never')"],
            actor="human:root",
        )


def test_allowlist_permits_only_the_named_destination(sandbox, tmp_path):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("8.8.8.8", 80))
        host_ip = probe.getsockname()[0]
    except OSError:
        pytest.skip("host has no default IPv4 route to derive its address")
    finally:
        probe.close()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 0))
    server.listen(4)
    server.settimeout(5)
    port = server.getsockname()[1]

    def serve() -> None:
        try:
            connection, _ = server.accept()
            connection.sendall(b"ALLOWED")
            connection.close()
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    policy = tmp_path / "allowlist.toml"
    policy.write_text(
        textwrap.dedent(
            f"""
            [network]
            mode = "allowlist"
            allow_private = true
            allow = ["{host_ip}:{port}"]
            """
        ),
        encoding="utf-8",
    )
    code = textwrap.dedent(
        f"""
        import socket, sys
        sock = socket.socket()
        sock.settimeout(1.5)
        try:
            sock.connect(("{host_ip}", {port}))
            print("ALLOWED:" + sock.recv(16).decode())
        except OSError as exc:
            print("ALLOWED_FAILED:" + type(exc).__name__)
        sock.close()

        sock = socket.socket()
        sock.settimeout(1.5)
        try:
            sock.connect(("1.1.1.1", 80))
            print("DENIED_FAILED:connected")
        except OSError as exc:
            print("DENIED:" + type(exc).__name__)
        sock.close()
        """
    )
    try:
        report = sandbox.run(
            ["/usr/bin/python3", "-I", "-c", code],
            actor="human:root",
            policy_file=str(policy),
        )
    finally:
        server.close()
        thread.join(timeout=2)

    assert report["status"] == "ok", report["stderr"]
    assert report["enforcement_verified"] is True
    assert report["network_mode"] == "allowlist"
    assert "ALLOWED:ALLOWED" in report["stdout"]
    assert "DENIED:" in report["stdout"]
    assert "DENIED_FAILED:connected" not in report["stdout"]

    # Cleanup must remove the namespace, veth and NAT table.
    namespace = report["controls"]["network"]["namespace"]
    assert namespace
    netns = subprocess.run(
        ["ip", "netns", "list"], capture_output=True, text=True, check=False
    )
    assert namespace not in netns.stdout
    host_link = "invh" + namespace[3:]
    link = subprocess.run(
        ["ip", "link", "show", host_link], capture_output=True, text=True, check=False
    )
    assert link.returncode != 0
    tables = subprocess.run(
        ["nft", "list", "tables"], capture_output=True, text=True, check=False
    )
    assert f"inv_nat_{report['run_id'][-6:]}" not in tables.stdout
