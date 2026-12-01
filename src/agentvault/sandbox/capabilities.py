"""Capability detection and security reporting.

Nothing here trusts installation success. Each control is probed against the
running kernel (or exercised in a short-lived child) and the report distinguishes
``available`` from ``enforced``. The launcher checks this report and refuses to
start when a profile requires a control that is absent.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

from ..config import Config
from . import cgroups, landlock, seccomp
from .policy import SandboxPolicy, resolve_identity

SYSTEM_EXEC_ROOTS = ("/usr", "/bin", "/sbin", "/lib", "/lib64")


def _run(command: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(command, 127, "", str(exc))


def _kernel() -> dict[str, Any]:
    uname = os.uname()
    try:
        version = platform.release()
    except Exception:  # pragma: no cover
        version = uname.release
    numeric = []
    for part in version.split("-")[0].split("."):
        if part.isdigit():
            numeric.append(int(part))
        else:
            break
    return {
        "release": uname.release,
        "version": version,
        "machine": uname.machine,
        "kernel_version": numeric,
    }


def _bubblewrap() -> dict[str, Any]:
    path = shutil.which("bwrap")
    if not path:
        return {"available": False, "version": None, "functional": False, "detail": "bwrap not installed"}
    result = _run([path, "--version"])
    version = (result.stdout or result.stderr or "").strip()
    # A real mount/PID/network namespace launch is the only meaningful probe.
    probe = _run(
        [
            path,
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--die-with-parent",
            "/usr/bin/true",
        ],
        timeout=8.0,
    )
    return {
        "available": True,
        "path": path,
        "version": version,
        "functional": probe.returncode == 0,
        "detail": "functional probe passed" if probe.returncode == 0 else (probe.stderr or "probe failed")[:300],
    }


def _user_namespaces() -> dict[str, Any]:
    max_namespaces = None
    try:
        max_namespaces = int(Path("/proc/sys/user/max_user_namespaces").read_text().strip())
    except (OSError, ValueError):
        pass
    probe = _run(["unshare", "--user", "true"], timeout=5.0)
    if probe.returncode != 0:
        # util-linux may be absent; fall back to a bwrap probe.
        probe = _run(
            [
                shutil.which("bwrap") or "bwrap",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--unshare-user",
                "--die-with-parent",
                "/usr/bin/true",
            ],
            timeout=5.0,
        )
    return {
        "available": probe.returncode == 0,
        "max_user_namespaces": max_namespaces,
        "detail": "unprivileged user namespace creation works"
        if probe.returncode == 0
        else (probe.stderr or "user namespace creation failed")[:300],
    }


def _landlock() -> dict[str, Any]:
    try:
        abi = landlock.abi_version()
    except Exception as exc:  # pragma: no cover - defensive
        return {"available": False, "abi": 0, "detail": str(exc)}
    return {
        "available": abi > 0,
        "abi": abi,
        "detail": f"Landlock ABI {abi}" if abi else "Landlock syscalls are not supported by this kernel",
        "enforced_by": "kernel LSM",
    }


def _seccomp() -> dict[str, Any]:
    available = seccomp.available()
    return {
        "available": available,
        "detail": "seccomp-BPF filter installation works"
        if available
        else "seccomp-BPF is unavailable or blocked",
        "arch": platform.machine(),
        "enforced_by": "kernel seccomp",
    }


def _cgroups() -> dict[str, Any]:
    capability = cgroups.CgroupSandbox.capability()
    capability["enforced_by"] = "cgroup v2"
    return capability


def _network() -> dict[str, Any]:
    root = os.geteuid() == 0
    ip = shutil.which("ip")
    nft = shutil.which("nft")
    detail_parts = []
    if not ip:
        detail_parts.append("ip not installed")
    if not nft:
        detail_parts.append("nft not installed")
    if not root:
        detail_parts.append("not root: allow-list mode unavailable")
    netns_probe = False
    if root and ip:
        name = f"invchk{os.getpid() % 100000}"
        add = _run([ip, "netns", "add", name], timeout=5.0)
        if add.returncode == 0:
            netns_probe = True
            _run([ip, "netns", "del", name], timeout=5.0)
        else:
            detail_parts.append((add.stderr or "netns creation failed")[:200])
    return {
        "available": bool(ip and nft and root and netns_probe),
        "ip": ip,
        "nft": nft,
        "root": root,
        "netns_probe": netns_probe,
        "offline_available": True,  # bwrap --unshare-net
        "allowlist_available": bool(ip and nft and root and netns_probe),
        "detail": "netns + veth + nftables available"
        if not detail_parts
        else "; ".join(detail_parts),
        "enforced_by": "Linux network namespace + nftables",
    }


def _systemd() -> dict[str, Any]:
    running = Path("/run/systemd/system").is_dir()
    state = None
    if running:
        result = _run(["systemctl", "is-system-running"], timeout=5.0)
        state = (result.stdout or result.stderr or "").strip() or None
    return {
        "available": running,
        "state": state,
        "used_for_sandboxing": False,
        "detail": (
            "systemd is running; this build uses bubblewrap and kernel primitives directly, "
            "not systemd unit sandboxing"
            if running
            else "systemd is not running"
        ),
    }


def _identity(name: str) -> dict[str, Any]:
    try:
        identity = resolve_identity(name)
        identity["available"] = True
        identity["detail"] = f"{identity['name']} uid={identity['uid']} gid={identity['gid']}"
        return identity
    except Exception as exc:
        return {
            "available": False,
            "name": name,
            "uid": None,
            "gid": None,
            "dedicated": False,
            "detail": str(exc),
        }


def _lsm() -> dict[str, Any]:
    lsm: list[str] = []
    try:
        text = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8")
        lsm = [item.strip() for item in text.split(",") if item.strip()]
    except OSError:
        pass
    return {
        "lsm": lsm,
        "apparmor": Path("/sys/kernel/security/apparmor").exists(),
        "landlock_in_lsm": "landlock" in lsm,
    }


def detect_capabilities(*, identity: str = "agentvault-agent") -> dict[str, Any]:
    return {
        "kernel": _kernel(),
        "controls": {
            "bubblewrap": _bubblewrap(),
            "user_namespaces": _user_namespaces(),
            "landlock": _landlock(),
            "seccomp": _seccomp(),
            "cgroup_v2": _cgroups(),
            "network": _network(),
            "systemd": _systemd(),
            "dedicated_identity": _identity(identity),
            "lsm": _lsm(),
        },
        "notes": [
            "Availability is probed, not inferred from package installation.",
            "A missing control is fatal for profiles that require it; there is no fallback.",
        ],
    }


def _control_status(name: str, ok: bool, detail: str, *, enforced_by: str) -> dict[str, Any]:
    return {
        "name": name,
        "ok": bool(ok),
        "status": "available" if ok else "missing",
        "detail": detail,
        "enforced_by": enforced_by,
    }


def profile_readiness(policy: SandboxPolicy, capabilities: dict[str, Any]) -> dict[str, Any]:
    controls = capabilities["controls"]
    required: list[dict[str, Any]] = []

    bwrap = controls["bubblewrap"]
    required.append(
        _control_status(
            "bubblewrap",
            bool(bwrap.get("available") and bwrap.get("functional")),
            bwrap.get("detail", ""),
            enforced_by="user-space launcher + namespaces",
        )
    )
    if policy.require_namespaces:
        userns = controls["user_namespaces"]
        required.append(
            _control_status(
                "user_namespaces",
                bool(userns.get("available")),
                userns.get("detail", ""),
                enforced_by="kernel namespaces",
            )
        )
    if policy.require_landlock:
        item = controls["landlock"]
        required.append(
            _control_status(
                "landlock",
                bool(item.get("available")),
                item.get("detail", ""),
                enforced_by="kernel LSM",
            )
        )
    if policy.require_seccomp:
        item = controls["seccomp"]
        required.append(
            _control_status(
                "seccomp",
                bool(item.get("available")),
                item.get("detail", ""),
                enforced_by="kernel seccomp",
            )
        )
    if policy.require_dedicated_identity:
        item = controls["dedicated_identity"]
        dedicated = bool(item.get("available") and item.get("dedicated") and item.get("uid") not in (None, 0))
        required.append(
            _control_status(
                "dedicated_identity",
                dedicated,
                item.get("detail", ""),
                enforced_by="kernel DAC + setuid",
            )
        )
    if policy.require_cgroup:
        item = controls["cgroup_v2"]
        required.append(
            _control_status(
                "cgroup_v2",
                bool(item.get("available")),
                item.get("detail", ""),
                enforced_by="cgroup v2",
            )
        )
    network = controls["network"]
    if policy.network == "offline":
        required.append(
            _control_status(
                "network_namespace",
                bool(controls["bubblewrap"].get("functional")),
                "bubblewrap creates a new network namespace",
                enforced_by="kernel network namespace",
            )
        )
    elif policy.network == "allowlist":
        required.append(
            _control_status(
                "network_allowlist",
                bool(network.get("allowlist_available")),
                network.get("detail", ""),
                enforced_by="netns + nftables",
            )
        )
    elif policy.network == "unrestricted":
        required.append(
            _control_status(
                "unrestricted_network_authorised",
                bool(policy.allow_unrestricted_network),
                "unrestricted networking is explicitly authorised; no egress filter",
                enforced_by="none",
            )
        )

    missing = [item["name"] for item in required if not item["ok"]]
    return {
        "profile": policy.profile,
        "network_mode": policy.network,
        "controls": required,
        "missing": missing,
        "ready": not missing,
        "verdict": (
            "sandbox profile can be enforced"
            if not missing
            else "refusing to launch: required controls are missing ("
            + ", ".join(missing)
            + ")"
        ),
    }


LIMITATIONS = [
    "Landlock restricts filesystem access for the sandbox process and its descendants; it does not revoke descriptors already opened by the controller.",
    "Seccomp uses a configurable deny-list of known dangerous syscalls, not an exhaustive allow-list. New syscalls are allowed unless added to the policy.",
    "Cross-process memory limits are enforced by cgroup v2 when available. RLIMIT_AS alone limits address space, not aggregate resident memory.",
    "No per-directory disk quota is implemented. RLIMIT_FSIZE limits individual file size and private tmpfs directories hold scratch data.",
    "The egress allow-list is IPv4-only. IPv6 destinations cannot be allow-listed; IPv6 is effectively unavailable in the allow-list namespace.",
    "systemd is detected but this backend does not generate systemd unit sandboxing. It uses bubblewrap, Landlock, seccomp, namespaces and cgroup v2 directly.",
    "GPU device access, kernel keyrings and host D-Bus are not provided inside the sandbox. keyctl/add_key/request_key are denied.",
    "User namespaces are used by bubblewrap for mount setup. The host UID is dropped before bubblewrap and verified with DAC ownership markers.",
    "Unrestricted network mode is explicitly not isolated and should only be used with a reviewed policy.",
]


def capability_report(
    config: Config | None = None,
    *,
    policy: SandboxPolicy | None = None,
    identity: str | None = None,
) -> dict[str, Any]:
    name = identity or (policy.identity if policy else None) or (
        config.sandbox.identity if config else "agentvault-agent"
    )
    capabilities = detect_capabilities(identity=name)
    report: dict[str, Any] = {
        "ok": True,
        "kernel": capabilities["kernel"],
        "controls": capabilities["controls"],
        "notes": capabilities["notes"],
        "limitations": LIMITATIONS,
    }
    if policy is not None:
        readiness = profile_readiness(policy, capabilities)
        report["readiness"] = readiness
        report["ok"] = readiness["ready"]
    if config is not None:
        report["project"] = {
            "id": config.project_id,
            "name": config.project_name,
            "root": str(config.root),
        }
        report["profile_policy"] = config.sandbox.default_profile
    return report


def doctor_summary(report: dict[str, Any]) -> str:
    lines = []
    kernel = report["kernel"]
    lines.append(
        f"Kernel {kernel['release']} ({kernel['machine']})  Landlock ABI "
        f"{report['controls']['landlock'].get('abi', 0)}"
    )
    for name, item in report["controls"].items():
        if name == "lsm":
            continue
        if isinstance(item, dict):
            ok = item.get("available", item.get("functional", False))
            mark = "OK" if ok else "MISSING"
            detail = item.get("detail") or item.get("state") or ""
            lines.append(f"  [{mark:7}] {name}: {detail}")
    if "readiness" in report:
        readiness = report["readiness"]
        lines.append(f"Profile readiness: {'READY' if readiness['ready'] else 'BLOCKED'}")
        if readiness["missing"]:
            lines.append("  Missing: " + ", ".join(readiness["missing"]))
    return "\n".join(lines)


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)
