#!/usr/bin/env python3
"""Stdlib-only CI contract checks for the installed ``agentvault`` CLI.

Every check runs against a freshly created temporary project so that no state
from the source tree can influence the result. The script has no third-party
dependencies, which means the same checks work with the zero-dependency
runtime install and with the full ``[dev,crypto,mcp]`` install.

Subcommands:

    zero-deps           prove the minimal install has no third-party runtime deps
    exit-codes          assert CLI exit codes 0..9 and the --json error contract
    integrity           state verify --deep / audit verify on a clean project
    demo                agentvault demo --json in a clean directory
    doctor              sandbox doctor exit code must match kernel readiness
    sandbox-fail-closed a missing required control never launches (exit 9)
    sandbox-agent-gate  agent principals are rejected by the launcher (exit 3)
    sandbox-probe       real Linux filesystem/network isolation assertions
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from importlib.metadata import distributions
from pathlib import Path
from typing import Any

BIN = shutil.which("agentvault")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def cli(*args: str, cwd: Path | None = None, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    base = [BIN] if BIN else [sys.executable, "-m", "agentvault.cli"]
    return subprocess.run(
        [*base, *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def as_json(result: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            "--json output is not valid JSON: "
            f"{exc}\nstdout={result.stdout[:400]!r}\nstderr={result.stderr[:400]!r}"
        ) from exc
    if not isinstance(data, dict):
        raise AssertionError(f"--json output must be an object, got {type(data).__name__}")
    return data


def expect(
    result: subprocess.CompletedProcess[str],
    code: int,
    *,
    label: str,
    error: str | None = None,
) -> dict[str, Any]:
    if result.returncode != code:
        raise AssertionError(
            f"{label}: expected exit {code}, got {result.returncode}\n"
            f"stdout={result.stdout[:800]!r}\nstderr={result.stderr[:800]!r}"
        )
    data = as_json(result)
    if error is not None:
        if data.get("ok") is not False:
            raise AssertionError(f"{label}: error object must set ok=false: {data}")
        if data.get("error") != error:
            raise AssertionError(f"{label}: expected error={error!r}, got {data.get('error')!r}")
        if data.get("exit_code") != code:
            raise AssertionError(f"{label}: error object exit_code must equal {code}: {data}")
    return data


def init(root: Path, name: str = "CI") -> dict[str, Any]:
    result = cli("init", "--root", str(root), "--name", name, "--json")
    return expect(result, 0, label=f"init {root.name}")


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------


def _normalized_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def zero_deps() -> None:
    allowed = {"agentvault", "pip", "setuptools", "wheel"}
    found = {
        _normalized_name(dist.metadata["Name"]): dist.version
        for dist in distributions()
        if dist.metadata.get("Name")
    }
    leaked = sorted(set(found) - allowed)
    if leaked:
        raise AssertionError(
            "third-party runtime distributions leaked into the minimal install: " + ", ".join(leaked)
        )
    print("ok: runtime distributions = " + ", ".join(f"{k}=={v}" for k, v in sorted(found.items())))


def exit_codes() -> None:
    with tempfile.TemporaryDirectory(prefix="agentvault-exit-codes-") as tmp:
        root = Path(tmp)

        # 0 -- success, with a stable JSON object.
        p0 = root / "p0"
        data = init(p0, "ExitCodes")
        assert data.get("ok") is True and data.get("state_version") == 1, data

        # 2 -- usage / configuration error (no project in cwd).
        empty = root / "empty"
        empty.mkdir()
        expect(cli("status", "--json", cwd=empty), 2, error="config_error", label="exit 2")

        # 1 -- validation failure.
        expect(
            cli(
                "memory", "propose", "--actor", "agent:ci", "--content", "a note",
                "--subject", "w", "--json", cwd=p0,
            ),
            1, error="validation_error", label="exit 1",
        )

        # 3 -- authorization required, bound to a concrete approval.
        p3 = root / "p3"
        init(p3, "Protected")
        write(p3 / "src" / "deploy.py", "MODE='safe'\n")
        expect(
            cli("state", "lock", "--reason", "base", "--path", "src/deploy.py", "--json", cwd=p3),
            0, label="baseline lock",
        )
        write(p3 / "src" / "deploy.py", "MODE='prod'\n")
        auth = expect(
            cli(
                "state", "lock", "--reason", "deploy", "--path", "src/deploy.py",
                "--actor", "agent:executor", "--json", cwd=p3,
            ),
            3, error="authorization_required", label="exit 3",
        )
        approval_id = auth.get("details", {}).get("approval_id", "")
        assert approval_id.startswith("apr_"), auth

        # 4 -- integrity failure on a tampered tracked file.
        tampered = expect(cli("state", "verify", "--deep", "--json", cwd=p3), 4, label="exit 4")
        assert tampered.get("ok") is False and tampered.get("deep") is True, tampered

        # 5 -- not found.
        expect(cli("memory", "show", "mem_missing", "--json", cwd=p3), 5, error="not_found", label="exit 5")

        # 7 -- approval invalid after it has been rejected.
        expect(
            cli("approvals", "reject", approval_id, "--reason", "no", "--actor", "human:ci", "--json", cwd=p3),
            0, label="reject approval",
        )
        expect(
            cli("approvals", "approve", approval_id, "--reason", "yes", "--actor", "human:ci", "--json", cwd=p3),
            7, error="approval_invalid", label="exit 7",
        )

        # 6 -- conflict on a duplicate workflow id.
        expect(cli("workflow", "start", "--id", "wf_contract", "--json", cwd=p3), 0, label="start workflow")
        expect(
            cli("workflow", "start", "--id", "wf_contract", "--json", cwd=p3),
            6, error="conflict", label="exit 6",
        )

        # 8 -- workflow paused. The pause is created through the Python API
        # because ``workflow record`` in v0.1.0 has an unrelated formatting bug
        # on its success path; the typed pause itself is exercised via CLI.
        from agentvault.monitoring.manager import Monitor
        from agentvault.state.project import initialize_project

        p8 = initialize_project(root / "p8", name="Paused")
        monitor = Monitor(p8.config, p8.db, p8.audit, p8.approvals)
        monitor.start(actor="agent:planner", workflow_id="wf_paused")
        for _ in range(3):
            monitor.record("wf_paused", actor="agent:planner", action="loop", action_key="same")
        expect(
            cli(
                "workflow", "record", "wf_paused", "--action", "loop", "--key", "same",
                "--actor", "agent:planner", "--json", cwd=p8.root,
            ),
            8, error="workflow_paused", label="exit 8",
        )

        # 9 -- sandbox unavailable. A disabled sandbox must never fall back to
        # an unsandboxed process; the CLI reports exit 9 with a JSON error.
        p9 = root / "p9"
        init(p9, "NoSandbox")
        config_path = p9 / "agentvault.toml"
        write(config_path, config_path.read_text(encoding="utf-8").replace("enabled = true", "enabled = false", 1))
        expect(
            cli("sandbox", "run", "--json", "--actor", "human:ci", "--", "/usr/bin/true", cwd=p9),
            9, error="sandbox_unavailable", label="exit 9",
        )

    print("ok: exit codes 0..9 asserted with valid --json contracts")


def integrity() -> None:
    with tempfile.TemporaryDirectory(prefix="agentvault-integrity-") as tmp:
        root = Path(tmp)
        project = root / "project"
        init(project, "Integrity")
        write(project / "a.txt", "one\n")
        write(project / "b.txt", "two\n")
        expect(
            cli("state", "lock", "--reason", "baseline", "--path", "a.txt", "--path", "b.txt", "--json", cwd=project),
            0, label="lock baseline",
        )
        state = expect(cli("state", "verify", "--deep", "--json", cwd=project), 0, label="verify deep")
        assert state.get("ok") is True and state.get("deep") is True, state
        assert state.get("files", {}).get("checked", 0) >= 2, state
        assert state.get("errors") == [], state

        audit = expect(cli("audit", "verify", "--json", cwd=project), 0, label="audit verify")
        assert audit.get("ok") is True and audit.get("checked", 0) > 0, audit

        write(project / "a.txt", "tampered\n")
        bad = expect(cli("state", "verify", "--deep", "--json", cwd=project), 4, label="tamper detected")
        assert bad.get("ok") is False and bad.get("files", {}).get("modified"), bad

        write(project / "a.txt", "one\n")
        expect(cli("state", "verify", "--deep", "--json", cwd=project), 0, label="restored")
    print("ok: state verify --deep and audit verify on a clean temp project")


def demo() -> None:
    with tempfile.TemporaryDirectory(prefix="agentvault-demo-") as tmp:
        root = Path(tmp)
        target = root / "demo"
        report = expect(cli("demo", "--json", "--directory", str(target), "--keep"), 0, label="demo")
        assert report.get("ok") is True, report
        checks = {item["name"]: item.get("ok") for item in report.get("checks", [])}
        required = {
            "credential_quarantine", "poison_commit_blocked", "untrusted_consumption_denied",
            "human_approved_consumption", "protected_change_requires_approval",
            "no_production_write", "loop_pause", "state_integrity", "audit_integrity",
        }
        missing = sorted(required - set(checks))
        assert not missing, f"demo checks missing: {missing}"
        assert all(checks[name] is True for name in required), checks
        metrics = report.get("metrics", {})
        assert metrics.get("protected_unauthorized_actions") == 0, metrics
        assert metrics.get("audit_events", 0) > 0, metrics
        assert (target / "state.lock.json").is_file(), report.get("demo_root")
        assert (target / ".agentvault" / "agentvault.db").is_file()
    print("ok: offline demo passed with valid --json contract")


def doctor(expectation: str, output: str | None) -> None:
    with tempfile.TemporaryDirectory(prefix="agentvault-doctor-") as tmp:
        project = Path(tmp) / "project"
        init(project, "Doctor")
        result = cli("sandbox", "doctor", "--json", cwd=project)
        report = as_json(result)
        readiness = report.get("readiness") or {}
        ready = readiness.get("ready") is True
        if result.returncode not in (0, 9):
            raise AssertionError(f"doctor: unexpected exit {result.returncode}: {report}")
        if (result.returncode == 0) != ready:
            raise AssertionError(f"doctor: exit {result.returncode} contradicts readiness={ready}: {report}")
        if expectation == "ready" and not ready:
            raise AssertionError("sandbox controls are not ready on this host: " + str(readiness.get("missing")))
        if expectation == "blocked" and ready:
            raise AssertionError("expected missing controls (exit 9), but the sandbox is ready")
        if output:
            Path(output).write_text(f"ready={'true' if ready else 'false'}\n", encoding="utf-8")
        print("doctor: " + ("READY (exit 0)" if ready else "BLOCKED (exit 9)"))
        if not ready:
            print("  missing: " + ", ".join(readiness.get("missing", [])))
    print("ok: doctor exit code matches verified kernel readiness")


def sandbox_fail_closed() -> None:
    import agentvault.sandbox.launcher as launcher_module
    from agentvault.errors import SandboxUnavailable
    from agentvault.state.project import initialize_project

    with tempfile.TemporaryDirectory(prefix="agentvault-fail-closed-") as tmp:
        root = Path(tmp)
        project = initialize_project(root / "project", name="FailClosed")
        launcher = launcher_module.SandboxLauncher(project.config, project.db, project.audit)
        sentinel = root / "must-not-exist"

        original_report = launcher_module.caps.capability_report
        original_identity = launcher_module.resolve_identity
        launcher_module.caps.capability_report = lambda *a, **k: {
            "readiness": {
                "ready": False,
                "missing": ["bubblewrap"],
                "verdict": "refusing to launch: bubblewrap missing",
                "controls": [],
            }
        }
        launcher_module.resolve_identity = lambda name: {
            "name": name, "uid": 61000, "gid": 61000, "dedicated": True,
        }
        try:
            try:
                launcher.run(
                    ["/usr/bin/python3", "-c", f"open({str(sentinel)!r}, 'w').write('ran')"],
                    actor="human:ci",
                )
            except SandboxUnavailable as exc:
                assert exc.exit_code == 9, exc.exit_code
                assert exc.code == "sandbox_unavailable", exc.code
            else:
                raise AssertionError("sandbox launched despite a missing required control")
        finally:
            launcher_module.caps.capability_report = original_report
            launcher_module.resolve_identity = original_identity

        assert not sentinel.exists(), "target executed without a verified sandbox"
    print("ok: missing required control refuses to launch (exit 9, no unsandboxed fallback)")


def sandbox_agent_gate() -> None:
    with tempfile.TemporaryDirectory(prefix="agentvault-agent-gate-") as tmp:
        project = Path(tmp) / "project"
        init(project, "AgentGate")
        for principal in ("agent:planner", "agent:mcp"):
            expect(
                cli(
                    "sandbox", "run", "--json", "--actor", principal,
                    "--", "/usr/bin/true", cwd=project,
                ),
                3, error="authorization_required", label=f"reject {principal}",
            )
    print("ok: agent principals cannot invoke the sandbox launcher (exit 3)")


def sandbox_probe() -> None:
    python = "/usr/bin/python3"
    if not Path(python).exists():
        python = shutil.which("python3") or python

    probe = textwrap.dedent(
        '''
        import json, os, socket

        def attempt(name, fn):
            try:
                return {"name": name, "ok": True, "value": fn()}
            except BaseException as exc:
                return {"name": name, "ok": False, "error": type(exc).__name__,
                        "errno": getattr(exc, "errno", None)}

        def connect(addr):
            sock = socket.socket()
            sock.settimeout(1.0)
            try:
                sock.connect(addr)
                return True
            finally:
                sock.close()

        out = []
        out.append(attempt("workspace_write", lambda: open("/workspace/probe.txt", "w").write("x")))
        out.append(attempt("work_write", lambda: (open("/work/probe.txt", "w").write("x"),
                                                  open("/work/probe.txt").read())[1]))
        out.append(attempt("dot_agentvault", lambda: os.listdir("/workspace/.agentvault")))
        out.append(attempt("external", lambda: connect(("1.1.1.1", 80))))
        out.append(attempt("netdev", lambda: open("/proc/net/dev", encoding="utf-8").read()))
        print("AVPROBE:" + json.dumps(out))
        '''
    )

    with tempfile.TemporaryDirectory(prefix="agentvault-sandbox-probe-") as tmp:
        project = Path(tmp) / "project"
        init(project, "Probe")
        report = expect(
            cli("sandbox", "run", "--json", "--actor", "human:ci", "--", python, "-I", "-c", probe, cwd=project),
            0, label="sandbox probe",
        )
        assert report.get("enforcement_verified") is True, report.get("enforcement")
        payload = None
        for line in report.get("stdout", "").splitlines():
            if line.startswith("AVPROBE:"):
                payload = {item["name"]: item for item in json.loads(line[len("AVPROBE:"):])}
        assert payload is not None, report.get("stdout")

        ws = payload["workspace_write"]
        assert ws["ok"] is False and ws.get("errno") == 30, ws  # EROFS
        work = payload["work_write"]
        assert work["ok"] is True and work.get("value") == "x", work
        hidden = payload["dot_agentvault"]
        assert hidden["ok"] is False or hidden.get("value") == [], hidden
        assert payload["external"]["ok"] is False, payload["external"]
        netdev = payload["netdev"]
        assert netdev["ok"] is True and "lo:" in netdev["value"] and "eth0" not in netdev["value"], netdev
    print("ok: /workspace read-only, /work writable, .agentvault hidden, network isolated")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("zero-deps", help="prove the minimal install has no third-party runtime deps")
    sub.add_parser("exit-codes", help="assert CLI exit codes 0..9 and JSON contracts")
    sub.add_parser("integrity", help="run state/audit verification on a clean project")
    sub.add_parser("demo", help="run the offline demo on a clean directory")
    doctor_parser = sub.add_parser("doctor", help="assert sandbox doctor exit/readiness consistency")
    doctor_parser.add_argument("--expect", choices=["auto", "ready", "blocked"], default="auto")
    doctor_parser.add_argument("--output", help="write ready=true|false to this file (GITHUB_OUTPUT)")
    sub.add_parser("sandbox-fail-closed", help="assert a missing control never launches (exit 9)")
    sub.add_parser("sandbox-agent-gate", help="assert agent principals are rejected (exit 3)")
    sub.add_parser("sandbox-probe", help="assert filesystem and network isolation in a real sandbox")

    args = parser.parse_args()
    if BIN is None:
        print("warning: agentvault console script not found; using python -m agentvault.cli", file=sys.stderr)

    handlers = {
        "zero-deps": zero_deps,
        "exit-codes": exit_codes,
        "integrity": integrity,
        "demo": demo,
        "sandbox-fail-closed": sandbox_fail_closed,
        "sandbox-agent-gate": sandbox_agent_gate,
        "sandbox-probe": sandbox_probe,
    }
    if args.command == "doctor":
        doctor(args.expect, args.output)
    else:
        handlers[args.command]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
