"""Trusted sandbox launcher.

The controller process stays outside the sandbox. It builds the plan, creates
the network namespace and cgroup, launches bubblewrap, drops to the dedicated
identity *before* executing untrusted code, enforces a wall-clock timeout, and
records the outcome in the audit chain.

Ordering matters:

* bubblewrap runs with controller privileges so it can create mount/PID/IPC/UTS
  namespaces and bind root-readable paths;
* the final trusted program in the chain is ``setpriv``, which clears groups,
  capabilities, the bounding set and sets ``no_new_privs`` before the jail;
* the jail applies Landlock + seccomp, verifies the identity with DAC markers,
  and only then execs the target.

Agents can never invoke this launcher: :meth:`SandboxLauncher.run` rejects any
``agent:`` actor. The launcher is an administrator/CLI operation, not an MCP
tool.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..audit.chain import AuditLog
from ..config import Config
from ..errors import (
    AuthorizationRequired,
    SandboxUnavailable,
    ValidationError,
)
from ..storage.db import Database
from ..util.canonical import digest
from ..util.ids import actor_kind, new_id, validate_actor
from ..util.time import now_iso
from . import capabilities as caps
from .cgroups import CgroupSandbox
from .network import NetworkSandbox
from .policy import (
    SandboxPolicy,
    build_plan,
    ensure_runtime_dirs,
    install_jail,
    load_policy,
    resolve_identity,
    write_plan,
)

PYTHON = "/usr/bin/python3"
BWRAP = "bwrap"


def seal_plan(plan: dict[str, Any]) -> dict[str, Any]:
    plan["plan_digest"] = digest({key: value for key, value in plan.items() if key != "plan_digest"})
    return plan


def _mount_args(mounts: list[dict[str, Any]]) -> list[str]:
    args: list[str] = []
    for mount in mounts:
        op = mount["op"]
        destination = mount["dest"]
        if not destination.startswith("/") or ".." in Path(destination).parts:
            raise ValidationError(f"unsafe mount destination: {destination!r}")
        if op == "ro-bind":
            args.extend(["--ro-bind", str(mount["source"]), destination])
        elif op == "bind":
            args.extend(["--bind", str(mount["source"]), destination])
        elif op == "tmpfs":
            args.extend(["--tmpfs", destination])
        elif op == "dir":
            args.extend(["--dir", destination])
        elif op == "proc":
            args.extend(["--proc", destination])
        elif op == "dev":
            args.extend(["--dev", destination])
        elif op == "symlink":
            args.extend(["--symlink", str(mount["source"]), destination])
        else:  # pragma: no cover - plan builder controls this
            raise ValidationError(f"unknown mount operation: {op}")
    return args


def _read_capped(pipe: Any, limit: int) -> tuple[bytes, int]:
    chunks: list[bytes] = []
    stored = 0
    total = 0
    while True:
        chunk = pipe.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if stored < limit:
            keep = chunk[: limit - stored]
            chunks.append(keep)
            stored += len(keep)
    return b"".join(chunks), total


class SandboxLauncher:
    def __init__(self, config: Config, db: Database, audit: AuditLog) -> None:
        self.config = config
        self.db = db
        self.audit = audit

    # -- policy / readiness ------------------------------------------------
    def policy(
        self, *, profile: str | None = None, policy_file: str | None = None
    ) -> SandboxPolicy:
        if not self.config.sandbox.enabled:
            raise SandboxUnavailable(
                "sandbox subsystem is disabled in agentvault.toml",
                hint="Set [sandbox] enabled = true after reviewing the policy.",
            )
        return load_policy(self.config, profile=profile, policy_file=policy_file)

    def readiness(
        self, policy: SandboxPolicy, *, identity: str | None = None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        identity_name = identity or policy.identity
        report = caps.capability_report(self.config, policy=policy, identity=identity_name)
        return report, report["readiness"]

    def _apply_lease(
        self,
        policy: SandboxPolicy,
        lease_id: str | None,
        *,
        actor: str | None = None,
    ) -> dict[str, Any] | None:
        """Verify a capability lease and tighten policy limits to it.

        The sandbox policy remains an upper bound: a lease can only reduce the
        effective CPU, memory, storage, process and timeout limits.
        """

        from ..capabilities.manager import CapabilityManager

        if lease_id is None:
            if self.config.capabilities.require_leases:
                raise AuthorizationRequired(
                    "sandbox execution requires a capability lease",
                    hint=(
                        "Issue a lease covering 'sandbox.run' with "
                        "'agentvault capability issue --agent NAME --operations sandbox.run'."
                    ),
                )
            return None
        manager = CapabilityManager(self.config, self.db, self.audit)
        lease = manager.verify(
            lease_id,
            operation="sandbox.run",
            actor=actor if actor and actor.startswith("agent:") else None,
        )
        resources = lease["resources"]
        for key in (
            "cpu_seconds",
            "cpu_percent",
            "memory_mb",
            "pids",
            "timeout_seconds",
            "file_size_mb",
            "open_files",
        ):
            if key in resources:
                setattr(policy, key, min(getattr(policy, key), int(resources[key])))
        storage = resources.get("storage_mb")
        if storage is not None:
            storage = int(storage)
            if policy.storage_mb is not None:
                storage = min(policy.storage_mb, storage)
            policy.storage_mb = storage
            policy.file_size_mb = min(policy.file_size_mb, storage)
        return lease

    def doctor(self, *, profile: str | None = None, policy_file: str | None = None) -> dict[str, Any]:
        policy = self.policy(profile=profile, policy_file=policy_file)
        report = caps.capability_report(self.config, policy=policy, identity=policy.identity)
        report["policy"] = policy.to_dict()
        report["rlimit_notes"] = {
            "cpu_seconds": "RLIMIT_CPU",
            "memory": "RLIMIT_AS + cgroup memory.max",
            "pids": "RLIMIT_NPROC + cgroup pids.max",
            "file_size": "RLIMIT_FSIZE",
            "disk": "no per-directory quota",
        }
        return report

    # -- plan preview ------------------------------------------------------
    def preview(
        self,
        command: list[str],
        *,
        profile: str | None = None,
        policy_file: str | None = None,
        allow_unrestricted_network: bool = False,
        lease_id: str | None = None,
    ) -> dict[str, Any]:
        policy = self.policy(profile=profile, policy_file=policy_file)
        self._apply_lease(policy, lease_id)
        self._check_unrestricted(policy, allow_unrestricted_network)
        identity = resolve_identity(policy.identity)
        if policy.require_dedicated_identity and not identity["dedicated"]:
            raise SandboxUnavailable(
                f"identity {identity['name']} (uid {identity['uid']}) is not a dedicated unprivileged account"
            )
        report = caps.capability_report(self.config, policy=policy, identity=policy.identity)
        plan = build_plan(self.config, policy, command)
        plan["identity"] = identity
        seal_plan(plan)
        bwrap = self._bwrap_argv(plan, identity, network_prefix=[])
        return {
            "ok": report["readiness"]["ready"],
            "policy": policy.to_dict(),
            "readiness": report["readiness"],
            "plan": plan,
            "bwrap_argv": [self._redact_argv(arg) for arg in bwrap],
            "notes": [
                "Preview only: no namespaces, cgroups or network rules were created.",
                "The plan digest binds the exact mounts, limits and command.",
            ],
        }

    # -- run ---------------------------------------------------------------
    def run(
        self,
        command: list[str],
        *,
        actor: str,
        profile: str | None = None,
        policy_file: str | None = None,
        allow_unrestricted_network: bool = False,
        lease_id: str | None = None,
    ) -> dict[str, Any]:
        validate_actor(actor)
        if actor_kind(actor) == "agent":
            raise AuthorizationRequired(
                "agents may not invoke the sandbox launcher",
                hint=(
                    "The launcher is a controller/administrator operation. Agents run "
                    "inside the sandbox; they cannot create or weaken one."
                ),
            )
        policy = self.policy(profile=profile, policy_file=policy_file)
        lease = self._apply_lease(policy, lease_id, actor=actor)
        self._check_unrestricted(policy, allow_unrestricted_network)
        identity = resolve_identity(policy.identity)
        if policy.require_dedicated_identity and not identity["dedicated"]:
            raise SandboxUnavailable(
                f"identity {identity['name']} is not dedicated; refusing to launch",
                hint="Use the agentvault-agent account or run 'agentvault sandbox identity ensure'.",
            )
        if os.geteuid() == 0 and identity["uid"] == 0:
            raise SandboxUnavailable("refusing to launch a sandbox as root")
        if os.geteuid() != 0 and identity["uid"] != os.geteuid():
            raise SandboxUnavailable(
                "switching to a different identity requires root",
                hint="Run the launcher as root, or use the 'dev' profile with your own identity.",
            )

        report = caps.capability_report(self.config, policy=policy, identity=policy.identity)
        readiness = report["readiness"]
        if not readiness["ready"]:
            raise SandboxUnavailable(
                readiness["verdict"], details={"missing": readiness["missing"], "report": readiness}
            )

        plan = build_plan(self.config, policy, command)
        plan["identity"] = identity
        seal_plan(plan)
        ensure_runtime_dirs(plan, identity)
        install_jail(plan)
        write_plan(plan)

        network = NetworkSandbox(plan)
        cgroup = CgroupSandbox(plan)
        network_info: dict[str, Any] = {}
        cgroup_info: dict[str, Any] = {}
        cgroup_active = False
        started = now_iso()
        started_monotonic = time.monotonic()
        status_data: dict[str, Any] | None = None
        stdout_bytes = b""
        stderr_bytes = b""
        stdout_total = 0
        stderr_total = 0
        timed_out = False
        exit_code: int | None = None
        spawn_error: str | None = None
        process: subprocess.Popen | None = None
        lease_manager = None
        run_registered = False

        try:
            try:
                network_info = network.prepare()
            except SandboxUnavailable:
                raise
            if policy.require_cgroup:
                cgroup_info = cgroup.prepare()
                cgroup_active = True
            else:
                ok, detail = cgroup.available()
                if ok:
                    try:
                        cgroup_info = cgroup.prepare()
                        cgroup_active = True
                    except SandboxUnavailable as exc:
                        cgroup_info = {"available": False, "detail": str(exc)}
                else:
                    cgroup_info = {"available": False, "detail": detail}

            bwrap = self._bwrap_argv(plan, identity, network_prefix=network.command_prefix())
            preexec = cgroup.place_preexec() if cgroup_active else None
            env = {
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "LC_ALL": "C",
                "HOME": "/nonexistent",
            }
            process = subprocess.Popen(
                bwrap,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
                preexec_fn=preexec,
                close_fds=True,
            )
            if lease_id:
                from ..capabilities.manager import CapabilityManager

                lease_manager = CapabilityManager(self.config, self.db, self.audit)
                cgroup_path = str(cgroup.path) if cgroup.path else None
                lease_manager.record_run(
                    run_id=plan["run_id"],
                    lease_id=lease_id,
                    actor=actor,
                    pid=process.pid,
                    pgid=process.pid,
                    cgroup_path=cgroup_path,
                    report={
                        "profile": policy.profile,
                        "policy_digest": plan["policy_digest"],
                        "plan_digest": plan["plan_digest"],
                    },
                )
                run_registered = True
            readers = [
                threading.Thread(
                    target=self._reader,
                    args=(process.stdout, self.config.sandbox.max_output_bytes, "stdout"),
                    daemon=True,
                ),
                threading.Thread(
                    target=self._reader,
                    args=(process.stderr, self.config.sandbox.max_output_bytes, "stderr"),
                    daemon=True,
                ),
            ]
            # Readers store their results on the threads to join deterministically.
            buffers: dict[str, tuple[bytes, int]] = {}
            lock = threading.Lock()

            def read_into(name: str, pipe: Any) -> None:
                data, total = _read_capped(pipe, self.config.sandbox.max_output_bytes)
                with lock:
                    buffers[name] = (data, total)

            readers = [
                threading.Thread(target=read_into, args=("stdout", process.stdout), daemon=True),
                threading.Thread(target=read_into, args=("stderr", process.stderr), daemon=True),
            ]
            for thread in readers:
                thread.start()
            try:
                exit_code = process.wait(timeout=policy.timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_group(process)
                try:
                    exit_code = process.wait(timeout=10)
                except subprocess.TimeoutExpired:  # pragma: no cover - extreme
                    exit_code = -signal.SIGKILL
            for thread in readers:
                thread.join(timeout=5)
            stdout_bytes, stdout_total = buffers.get("stdout", (b"", 0))
            stderr_bytes, stderr_total = buffers.get("stderr", (b"", 0))
        except (OSError, subprocess.SubprocessError) as exc:
            spawn_error = f"{type(exc).__name__}: {exc}"
        finally:
            cgroup_stats = cgroup.stats()
            cgroup.cleanup()
            network.cleanup()
            status_data = self._read_status(plan)

        finished = now_iso()
        duration_ms = int((time.monotonic() - started_monotonic) * 1000)
        enforcement = self._enforcement_status(
            plan, status_data, exit_code=exit_code, timed_out=timed_out, spawn_error=spawn_error
        )
        if exit_code == 0 and not timed_out and not spawn_error:
            run_status = "ok"
        elif timed_out:
            run_status = "timeout"
        elif spawn_error:
            run_status = "spawn_error"
        elif exit_code == 125:
            run_status = "jail_failed"
        else:
            run_status = "failed"

        report = {
            "run_id": plan["run_id"],
            "profile": policy.profile,
            "network_mode": policy.network,
            "target": {
                "name": Path(plan["target"]["executable"]).name,
                "digest": plan["target"]["digest"],
                "exit_code": exit_code,
            },
            "actor": actor,
            "lease_id": lease_id,
            "identity": identity,
            "started_at": started,
            "finished_at": finished,
            "duration_ms": duration_ms,
            "timed_out": timed_out,
            "status": run_status,
            "spawn_error": spawn_error,
            "exit_code": exit_code,
            "enforcement_verified": enforcement["verified"],
            "enforcement": enforcement,
            "controls": {
                "network": network_info,
                "cgroup": cgroup_info or {"available": False},
                "cgroup_active": cgroup_active,
                "max_output_bytes": self.config.sandbox.max_output_bytes,
            },
            "resources": plan["resources"],
            "cgroup_stats": cgroup_stats,
            "policy_digest": plan["policy_digest"],
            "plan_digest": plan["plan_digest"],
            "stdout": stdout_bytes.decode("utf-8", "replace"),
            "stderr": stderr_bytes.decode("utf-8", "replace"),
            "stdout_bytes": stdout_total,
            "stderr_bytes": stderr_total,
            "output_truncated": stdout_total > len(stdout_bytes) or stderr_total > len(stderr_bytes),
            "protected_paths": plan["protected_paths"],
            "warnings": plan["warnings"],
            "runtime_dir": plan["critical_paths"]["runtime"],
        }

        # The audit record contains no argv and no output: both may contain
        # secrets. Only digests, control facts and resource accounting are kept.
        outcome = "success" if run_status == "ok" and enforcement["verified"] else "failure"
        self.audit.append(
            actor=actor,
            event_type="sandbox.launched",
            resource=f"project:{self.config.project_id}",
            outcome=outcome,
            payload={
                "run_id": plan["run_id"],
                "lease_id": lease_id,
                "profile": policy.profile,
                "network_mode": policy.network,
                "policy_digest": plan["policy_digest"],
                "plan_digest": plan["plan_digest"],
                "target_digest": plan["target"]["digest"],
                "target_name": Path(plan["target"]["executable"]).name,
                "identity_uid": identity["uid"],
                "identity_name": identity["name"],
                "exit_code": exit_code,
                "timed_out": timed_out,
                "status": run_status,
                "enforcement_verified": enforcement["verified"],
                "controls": enforcement["controls"],
                "resources": plan["resources"],
                "cgroup_active": cgroup_active,
                "cgroup": {
                    "oom_killed": cgroup_stats.get("oom_killed"),
                    "memory_peak_bytes": cgroup_stats.get("memory_peak_bytes"),
                    "pids_peak": cgroup_stats.get("pids_peak"),
                },
                "output_bytes": stdout_total + stderr_total,
            },
        )
        self._record_run(report)
        if lease_manager is not None and run_registered:
            lease_manager.finish_run(
                plan["run_id"],
                status=run_status,
                report={
                    "exit_code": exit_code,
                    "timed_out": timed_out,
                    "enforcement_verified": enforcement["verified"],
                    "cgroup_active": cgroup_active,
                    "duration_ms": duration_ms,
                },
            )
        self._prune(Path(plan["critical_paths"]["runtime"]).parent)
        return report

    def _check_unrestricted(self, policy: SandboxPolicy, explicit: bool) -> None:
        if policy.network != "unrestricted":
            return
        if not (explicit and policy.allow_unrestricted_network and self.config.sandbox.allow_unrestricted_network):
            raise SandboxUnavailable(
                "unrestricted network access was not explicitly authorised",
                hint=(
                    "Set allow_unrestricted = true in the policy and "
                    "[sandbox] allow_unrestricted_network = true, then pass "
                    "--allow-unrestricted-network."
                ),
            )

    def _bwrap_argv(
        self,
        plan: dict[str, Any],
        identity: dict[str, Any],
        *,
        network_prefix: list[str],
    ) -> list[str]:
        args: list[str] = list(network_prefix)
        if os.geteuid() == 0:
            args.append(shutil.which(BWRAP) or BWRAP)
            # bubblewrap stays privileged for namespace/mount setup only.
        else:
            args.append(shutil.which(BWRAP) or BWRAP)

        args.extend(
            [
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
            ]
        )
        if plan["network"]["mode"] == "offline":
            args.append("--unshare-net")
        if os.geteuid() != 0:
            # Unprivileged bubblewrap needs a user namespace for mounts.
            args.append("--unshare-user")
        args.extend(["--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try"])
        args.extend(["--hostname", "agentvault-sandbox"])
        args.extend(_mount_args(plan["mounts"]))
        args.extend(["--chdir", plan["cwd"]])

        executable = plan["target"]["executable"]
        if os.geteuid() == 0:
            # Drop the host UID before any untrusted code runs. --bounding-set=-all
            # removes the capability bounding set so a setuid helper cannot
            # regain privileges; --no-new-privs is belt-and-braces.
            args.extend(
                [
                    shutil.which("setpriv") or "/usr/bin/setpriv",
                    f"--reuid={identity['uid']}",
                    f"--regid={identity['gid']}",
                    "--clear-groups",
                    "--no-new-privs",
                    "--bounding-set=-all",
                ]
            )
        args.extend(
            [
                PYTHON,
                "-I",
                "/run/agentvault/jail.py",
                "--plan",
                "/run/agentvault/plan.json",
                "--plan-digest",
                plan["plan_digest"],
            ]
        )
        # The jail reads the target from the plan; this keeps argv out of /proc
        # of a potentially hostile observer inside the same PID namespace.
        _ = executable
        return args

    @staticmethod
    def _redact_argv(argv: list[str]) -> str:
        if not argv:
            return ""
        # Avoid dumping full paths of controller-owned runtime directories.
        rendered = " ".join(argv)
        return rendered[:2000]

    def _kill_group(self, process: subprocess.Popen) -> None:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.kill()
            except OSError:
                pass

    @staticmethod
    def _read_status(plan: dict[str, Any]) -> dict[str, Any] | None:
        path = Path(plan["critical_paths"]["status"]) / "status.json"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return None
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        return data

    def _enforcement_status(
        self,
        plan: dict[str, Any],
        status: dict[str, Any] | None,
        *,
        exit_code: int | None,
        timed_out: bool,
        spawn_error: str | None,
    ) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        problems: list[str] = []

        def check(name: str, ok: bool, detail: str) -> None:
            checks.append({"name": name, "ok": bool(ok), "detail": detail})
            if not ok:
                problems.append(name)

        check("process_spawned", spawn_error is None, spawn_error or "launcher spawned bubblewrap")
        valid = bool(
            status
            and status.get("ok") is True
            and status.get("run_id") == plan["run_id"]
            and status.get("plan_digest") == plan["plan_digest"]
        )
        check("jail_status", valid, "jail wrote a bound pre-exec status" if valid else "jail status missing or unbound")
        if status and status.get("ok"):
            identity_status = status.get("identity") or {}
            check(
                "identity",
                bool(identity_status.get("markers") == "ok"),
                "DAC markers prove the identity change",
            )
            check(
                "capabilities_cleared",
                identity_status.get("cap_eff") == "0000000000000000"
                or (
                    plan.get("identity_mode") == "userns-self"
                    and identity_status.get("no_new_privs") == "1"
                ),
                f"CapEff={identity_status.get('cap_eff')} NoNewPrivs={identity_status.get('no_new_privs')}",
            )
            check(
                "landlock",
                bool((status.get("landlock") or {}).get("enforced")),
                f"ABI {(status.get('landlock') or {}).get('abi')}",
            )
            check(
                "seccomp",
                bool((status.get("seccomp") or {}).get("enforced")),
                f"{status.get('seccomp', {}).get('denied')} syscalls, mode {status.get('seccomp', {}).get('action')}",
            )
            check(
                "network_namespace",
                bool((status.get("network") or {}).get("namespace_changed"))
                or plan["network"]["mode"] == "unrestricted",
                f"mode {plan['network']['mode']}",
            )
            check(
                "rlimits",
                bool(status.get("rlimits")),
                f"{len(status.get('rlimits') or {})} limits applied",
            )
        else:
            check("identity", False, "no trusted status")
            check("capabilities_cleared", False, "no trusted status")
            check("landlock", False, "no trusted status")
            check("seccomp", False, "no trusted status")
            check("network_namespace", False, "no trusted status")
            check("rlimits", False, "no trusted status")

        # setpriv/jail failures exit 125 by contract.
        check(
            "jail_reached_exec",
            exit_code != 125,
            "exit 125 means the jail refused to exec the target" if exit_code == 125 else "no jail failure exit",
        )
        if exit_code == 126:
            check("cgroup_placement", False, "cgroup placement failed before exec")
        verified = not problems
        return {
            "verified": verified,
            "checks": checks,
            "problems": problems,
            "controls": {item["name"]: item["ok"] for item in checks},
            "status": status,
            "verdict": (
                "kernel controls were applied and verified before exec"
                if verified
                else "sandbox enforcement could not be verified"
            ),
        }

    def _record_run(self, report: dict[str, Any]) -> None:
        record = {
            "id": report["run_id"],
            "profile": report["profile"],
            "network_mode": report["network_mode"],
            "actor": report["actor"],
            "policy_digest": report["policy_digest"],
            "target_digest": report["target"]["digest"],
            "target_name": report["target"]["name"],
            "started_at": report["started_at"],
            "finished_at": report["finished_at"],
            "exit_code": report["exit_code"],
            "status": report["status"],
            "enforcement_verified": 1 if report["enforcement_verified"] else 0,
            "report": json.dumps({k: v for k, v in report.items() if k not in {"stdout", "stderr"}}, sort_keys=True),
        }
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO sandbox_runs
                        (id, profile, network_mode, actor, policy_digest, target_digest,
                         target_name, started_at, finished_at, exit_code, status,
                         enforcement_verified, report)
                    VALUES (:id, :profile, :network_mode, :actor, :policy_digest, :target_digest,
                            :target_name, :started_at, :finished_at, :exit_code, :status,
                            :enforcement_verified, :report)
                    """,
                    record,
                )
        except sqlite3.Error:
            # The audit event already records the launch; a report-row failure
            # must not turn a completed sandbox run into a crash.
            pass

    def _prune(self, runs_root: Path) -> None:
        try:
            entries = sorted(
                (path for path in runs_root.iterdir() if path.is_dir()),
                key=lambda path: path.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            return
        for stale in entries[self.config.sandbox.keep_runs :]:
            if stale.resolve().parent != runs_root.resolve():
                continue
            try:
                shutil.rmtree(stale)
            except OSError:
                pass

    # -- reporting ---------------------------------------------------------
    def runs(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM sandbox_runs ORDER BY started_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        result = []
        for row in rows:
            record = dict(row)
            try:
                record["report"] = json.loads(record["report"])
            except (TypeError, ValueError):
                record["report"] = {}
            result.append(record)
        return result

    @staticmethod
    def _reader(pipe: Any, limit: int, name: str) -> tuple[bytes, int]:  # pragma: no cover
        return _read_capped(pipe, limit)
