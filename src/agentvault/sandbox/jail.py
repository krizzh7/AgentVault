#!/usr/bin/env python3
"""Inner jail: apply kernel confinement, then exec the untrusted command.

This file runs *inside* bubblewrap's mount/PID/user namespaces as the dropped
identity. It is copied next to the plan and executed by the system Python with
``-I`` (isolated mode). It must not import the AgentVault package: the jail is
self-contained so the controller's code and database are not exposed.

Fail-closed contract: every check writes a failure status (when possible),
prints a diagnostic to stderr and exits with 125. The target is only exec'd
after identity markers, Landlock, seccomp, rlimits and the network namespace
check have all succeeded.
"""

from __future__ import annotations

import hashlib
import json
import os
import resource
import sys

EXIT_JAIL_FAILURE = 125
PLAN_PATH = "/run/agentvault/plan.json"
STATUS_PATH = "/run/agentvault/status/status.json"
IDENTITY_MARKER = "/run/agentvault/identity-check"
ROOT_MARKER = "/run/agentvault/root-check"


def _emit(message: str) -> None:
    try:
        sys.stderr.write(f"[agentvault-sandbox] {message}\n")
        sys.stderr.flush()
    except Exception:
        pass


def _write_status(payload: dict) -> None:
    try:
        directory = os.path.dirname(STATUS_PATH)
        os.makedirs(directory, exist_ok=True)
        temporary = STATUS_PATH + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, STATUS_PATH)
        os.chmod(STATUS_PATH, 0o600)
    except Exception as exc:  # status must never mask the real failure
        _emit(f"could not write status: {exc}")


def _fail(message: str, *, details: dict | None = None) -> "NoReturn":  # type: ignore[name-defined]
    _emit(f"DENIED: {message}")
    _write_status(
        {
            "ok": False,
            "stage": "pre-exec",
            "error": message,
            "details": details or {},
            "pid": os.getpid(),
            "uid": os.getuid(),
            "gid": os.getgid(),
        }
    )
    raise SystemExit(EXIT_JAIL_FAILURE)


def canonical_digest(value: dict) -> str:
    body = {key: item for key, item in value.items() if key != "plan_digest"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read(4096)


def check_identity(plan: dict) -> dict:
    """Prove the process is the dropped identity, not host root.

    A file readable only by the sandbox identity must be readable, and a file
    owned by root with no access must be unreadable. This uses kernel DAC, not
    the ``uid_map`` reported inside a user namespace (where root can map to an
    apparently unprivileged uid).
    """

    try:
        readable = _read(IDENTITY_MARKER).strip() == "identity-ok"
    except OSError as exc:
        _fail(f"identity marker is not readable ({exc.strerror}); refusing to run")
    if not readable:
        _fail("identity marker has unexpected content")

    try:
        _read(ROOT_MARKER)
    except PermissionError:
        pass
    except OSError as exc:
        _fail(f"root marker check failed unexpectedly: {exc.strerror}")
    else:
        _fail(
            "process can read a root-only marker; it did not drop to an unprivileged identity"
        )

    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            capabilities = "unknown"
            no_new_privs = "unknown"
            for line in handle:
                if line.startswith("CapEff:"):
                    capabilities = line.split(":", 1)[1].strip()
                elif line.startswith("NoNewPrivs:"):
                    no_new_privs = line.split(":", 1)[1].strip()
    except OSError:
        capabilities = "unknown"
        no_new_privs = "unknown"
    mode = plan_mode(plan)
    if mode == "setpriv":
        if capabilities != "0000000000000000":
            _fail(f"effective capabilities were not cleared (CapEff={capabilities})")
    else:
        # Unprivileged bubblewrap creates a user namespace in which the caller
        # legitimately holds capabilities. Those capabilities are scoped to the
        # namespace and cannot affect the host; what matters is no_new_privs and
        # the fact that the process is actually in a different user namespace.
        if no_new_privs != "1":
            _fail("no_new_privs is not set for the sandboxed process")
        try:
            uid_map = _read("/proc/self/uid_map").split()
        except OSError:
            uid_map = []
        if len(uid_map) < 3:
            _fail("user namespace mapping is missing; isolation mode is unverified")
        if capabilities == "0000000000000000":
            pass  # dropped further by policy; still acceptable
    return {
        "markers": "ok",
        "cap_eff": capabilities,
        "no_new_privs": no_new_privs,
        "mode": mode,
    }


_PLAN_MODE = "setpriv"


def plan_mode(plan: dict) -> str:
    return str(plan.get("identity_mode", _PLAN_MODE))


def check_network(plan: dict) -> dict:
    mode = plan["network"]["mode"]
    try:
        netns = os.readlink("/proc/self/ns/net")
    except OSError as exc:
        _fail(f"cannot inspect network namespace: {exc}")
    changed = netns != plan["network"].get("host_netns")
    if mode in {"offline", "allowlist"} and not changed:
        _fail("network namespace isolation is not active")

    default_route = False
    try:
        lines = _read("/proc/net/route").splitlines()[1:]
        default_route = any(line.split()[1] == "00000000" for line in lines if line.split())
    except OSError:
        default_route = True
    if mode == "offline" and default_route:
        _fail("offline sandbox has a default route")
    return {
        "mode": mode,
        "namespace_changed": changed,
        "default_route": default_route,
    }


def apply_rlimits(resources: dict) -> dict:
    limits = {
        "cpu_seconds": (resource.RLIMIT_CPU, int(resources["cpu_seconds"]), int(resources["cpu_seconds"])),
        "memory_bytes": (
            resource.RLIMIT_AS,
            int(resources["memory_mb"]) * 1024 * 1024,
            int(resources["memory_mb"]) * 1024 * 1024,
        ),
        "file_size_bytes": (
            resource.RLIMIT_FSIZE,
            int(resources["file_size_mb"]) * 1024 * 1024,
            int(resources["file_size_mb"]) * 1024 * 1024,
        ),
        "open_files": (
            resource.RLIMIT_NOFILE,
            int(resources["open_files"]),
            int(resources["open_files"]),
        ),
        "processes": (resource.RLIMIT_NPROC, int(resources["pids"]), int(resources["pids"])),
        "core": (resource.RLIMIT_CORE, 0, 0),
    }
    applied: dict[str, list[int]] = {}
    for name, (which, soft, hard) in limits.items():
        try:
            current_soft, current_hard = resource.getrlimit(which)
            if current_hard != resource.RLIM_INFINITY and hard > current_hard:
                hard = current_hard
                soft = min(soft, hard)
            resource.setrlimit(which, (soft, hard))
            got_soft, got_hard = resource.getrlimit(which)
            applied[name] = [int(got_soft), int(got_hard)]
        except (OSError, ValueError) as exc:
            _fail(f"cannot apply rlimit {name}: {exc}")
    return applied


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] != "--plan":
        _emit("usage: jail.py --plan /run/agentvault/plan.json [--plan-digest DIGEST]")
        return EXIT_JAIL_FAILURE

    plan_path = sys.argv[2]
    expected = None
    if len(sys.argv) >= 5 and sys.argv[3] == "--plan-digest":
        expected = sys.argv[4]
    try:
        with open(plan_path, encoding="utf-8") as handle:
            plan = json.load(handle)
    except (OSError, ValueError) as exc:
        _emit(f"cannot read plan: {exc}")
        return EXIT_JAIL_FAILURE

    computed = canonical_digest(plan)
    if plan.get("plan_digest") != computed or (expected and expected != computed):
        _fail("plan digest mismatch; refusing to execute")

    os.umask(0o077)
    identity = check_identity(plan)
    network = check_network(plan)
    rlimits = apply_rlimits(plan["resources"])

    try:
        sys.path.insert(0, "/run/agentvault")
        import landlock  # type: ignore
        import seccomp  # type: ignore

        landlock_report = landlock.apply(plan["landlock"])
    except Exception as exc:
        _fail(f"Landlock enforcement failed: {exc}")
    try:
        seccomp_report = seccomp.apply(
            plan["seccomp"]["deny"], kill=bool(plan["seccomp"].get("kill"))
        )
    except Exception as exc:
        _fail(f"seccomp enforcement failed: {exc}")

    if not landlock_report.get("enforced") or not seccomp_report.get("enforced"):
        _fail("kernel confinement reported not enforced")

    status = {
        "ok": True,
        "stage": "pre-exec",
        "run_id": plan.get("run_id"),
        "plan_digest": computed,
        "pid": os.getpid(),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "identity": identity,
        "network": network,
        "rlimits": rlimits,
        "landlock": {
            "enforced": landlock_report["enforced"],
            "abi": landlock_report["abi"],
            "rules": landlock_report["rules"],
        },
        "seccomp": {
            "enforced": seccomp_report["enforced"],
            "arch": seccomp_report["arch"],
            "denied": len(seccomp_report["denied"]),
            "filter_count": seccomp_report["filter_count"],
            "action": seccomp_report["action"],
        },
        "controls": ["namespaces", "identity", "rlimits", "landlock", "seccomp", "network"],
    }
    _write_status(status)

    cwd = plan.get("cwd", "/work")
    try:
        os.chdir(cwd)
    except OSError as exc:
        _fail(f"cannot change to sandbox cwd {cwd}: {exc}")

    environment = {str(key): str(value) for key, value in plan.get("environment", {}).items()}
    argv = [str(item) for item in plan["target"]["argv"]]
    executable = plan["target"]["executable"]
    try:
        os.closerange(3, 256)
    except OSError:
        pass
    try:
        os.execve(executable, argv, environment)
    except OSError as exc:
        _fail(f"cannot exec {executable}: {exc}")
    return EXIT_JAIL_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
