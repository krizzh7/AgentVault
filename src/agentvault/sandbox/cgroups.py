"""Resource limits through rlimits and cgroup v2.

Rlimits are always applied by the jail (CPU seconds, address space, file size,
open files, processes). cgroup v2 adds aggregate memory and PID accounting for
the whole process tree, which rlimits cannot express. Both are reported
separately so the capability report never implies a limit that is not active.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import time
from pathlib import Path
from typing import Any

from ..errors import SandboxUnavailable

CGROUP_ROOT = Path("/sys/fs/cgroup")
BASE = CGROUP_ROOT / "agentvault"


class CgroupSandbox:
    def __init__(self, plan: dict[str, Any]) -> None:
        self.plan = plan
        self.path: Path | None = None
        self.limits: dict[str, Any] = {}
        self._prepared = False

    # -- capability --------------------------------------------------------
    @staticmethod
    def capability() -> dict[str, Any]:
        controllers: list[str] = []
        try:
            controllers = (CGROUP_ROOT / "cgroup.controllers").read_text(encoding="utf-8").split()
        except OSError:
            pass
        writable = False
        detail = "cgroup v2 is not mounted"
        if controllers:
            if os.geteuid() != 0:
                detail = "cgroup v2 is mounted but creating cgroups requires root or delegation"
            else:
                try:
                    probe = CGROUP_ROOT / ".agentvault-probe"
                    probe.mkdir(exist_ok=True)
                    probe.rmdir()
                    writable = True
                    detail = "cgroup v2 root is writable"
                except OSError as exc:
                    detail = f"cgroup v2 root is not writable: {exc.strerror}"
        return {
            "available": writable,
            "controllers": controllers,
            "usable": [name for name in ("memory", "pids", "cpu") if name in controllers],
            "detail": detail,
        }

    def available(self) -> tuple[bool, str]:
        capability = self.capability()
        if not capability["available"]:
            return False, capability["detail"]
        missing = [name for name in ("memory", "pids") if name not in capability["controllers"]]
        if missing:
            return False, f"missing cgroup controllers: {', '.join(missing)}"
        return True, capability["detail"]

    # -- lifecycle ---------------------------------------------------------
    def _write(self, path: Path, value: str) -> None:
        try:
            path.write_text(value + "\n", encoding="utf-8")
        except OSError as exc:
            raise SandboxUnavailable(
                f"cannot write cgroup limit {path.name}: {exc.strerror}",
                details={"path": str(path)},
            ) from exc

    def _read(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def prepare(self) -> dict[str, Any]:
        ok, detail = self.available()
        if not ok:
            raise SandboxUnavailable(f"cgroup v2 limits cannot be enforced: {detail}")

        try:
            BASE.mkdir(mode=0o755, exist_ok=True)
        except OSError as exc:
            raise SandboxUnavailable(f"cannot create cgroup base: {exc.strerror}") from exc
        try:
            available = (BASE / "cgroup.controllers").read_text(encoding="utf-8").split()
            enable = [f"+{name}" for name in ("memory", "pids", "cpu") if name in available]
            if enable:
                (BASE / "cgroup.subtree_control").write_text(
                    " ".join(enable) + "\n", encoding="utf-8"
                )
        except OSError as exc:
            raise SandboxUnavailable(
                f"cannot enable cgroup controllers on {BASE}: {exc.strerror}",
                hint="Another process may be using the cgroup, or this container forbids nested cgroups.",
            ) from exc

        run_id = re.sub(r"[^A-Za-z0-9_.-]", "_", self.plan["run_id"])
        path = BASE / f"run-{run_id}"
        try:
            path.mkdir(mode=0o755, exist_ok=False)
        except OSError as exc:
            raise SandboxUnavailable(f"cannot create cgroup {path}: {exc.strerror}") from exc

        resources = self.plan["resources"]
        memory_bytes = int(resources["memory_mb"]) * 1024 * 1024
        pids = int(resources["pids"])
        period = 100_000
        quota = max(1_000, int(period * int(resources["cpu_percent"]) / 100))

        self._write(path / "memory.max", str(memory_bytes))
        if (path / "memory.swap.max").exists():
            self._write(path / "memory.swap.max", "0")
        if (path / "memory.oom.group").exists():
            self._write(path / "memory.oom.group", "1")
        self._write(path / "pids.max", str(pids))
        if (path / "cpu.max").exists():
            self._write(path / "cpu.max", f"{quota} {period}")

        # Read back: a limit that cannot be read back is treated as unenforced.
        readback = {
            "memory.max": self._read(path / "memory.max"),
            "pids.max": self._read(path / "pids.max"),
            "cpu.max": self._read(path / "cpu.max"),
        }
        if readback["memory.max"] not in {str(memory_bytes), "max"}:
            self.cleanup()
            raise SandboxUnavailable(
                "memory.max did not take effect", details={"readback": readback}
            )
        if readback["memory.max"] == "max":
            self.cleanup()
            raise SandboxUnavailable("memory controller is not active for this cgroup")
        if readback["pids.max"] not in {str(pids), "max"}:
            self.cleanup()
            raise SandboxUnavailable("pids.max did not take effect")

        self.path = path
        self.limits = {
            "memory_bytes": memory_bytes,
            "pids": pids,
            "cpu_quota_us": quota,
            "cpu_period_us": period,
            "readback": readback,
        }
        self._prepared = True
        return dict(self.limits)

    @property
    def procs_path(self) -> str | None:
        if not self.path:
            return None
        return str(self.path / "cgroup.procs")

    def place_preexec(self) -> None:
        """Return a preexec hook that moves the child into the cgroup.

        Called by the launcher only when cgroups are in use. Placement happens
        between fork and exec, so even a very short-lived target is accounted
        for.
        """

        if not self.path:
            return
        procs = str(self.path / "cgroup.procs")

        def _place() -> None:  # pragma: no cover - runs in the forked child
            try:
                fd = os.open(procs, os.O_WRONLY)
                try:
                    os.write(fd, str(os.getpid()).encode("ascii"))
                finally:
                    os.close(fd)
            except OSError:
                # The jail verifies cgroup membership? It cannot see the host
                # cgroup tree. A failure here is fatal: use an exec of false so
                # the target never runs outside the limits.
                os._exit(126)

        return _place  # type: ignore[return-value]

    def stats(self) -> dict[str, Any]:
        if not self.path:
            return {}
        events = self._read(self.path / "memory.events")
        event_map: dict[str, int] = {}
        for line in events.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                event_map[parts[0]] = int(parts[1])
        return {
            "memory_peak_bytes": _int(self._read(self.path / "memory.peak")),
            "memory_current_bytes": _int(self._read(self.path / "memory.current")),
            "pids_peak": _int(self._read(self.path / "pids.peak")),
            "memory_events": event_map,
            "oom_killed": bool(event_map.get("oom_kill")),
            "cpu_stat": self._read(self.path / "cpu.stat"),
        }

    def membership(self, pid: int) -> str | None:
        """Return the cgroup path for a pid, used for post-run verification."""

        try:
            for line in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines():
                if line.startswith("0::"):
                    return line[3:]
        except OSError:
            return None
        return None

    def cleanup(self) -> None:
        if not self.path:
            return
        path = self.path
        # Kill any surviving processes before removing the cgroup.
        if (path / "cgroup.kill").exists():
            try:
                (path / "cgroup.kill").write_text("1\n", encoding="utf-8")
            except OSError:
                pass
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            procs = self._read(path / "cgroup.procs")
            if not procs:
                break
            for pid_text in procs.split():
                try:
                    os.kill(int(pid_text), signal.SIGKILL)
                except (OSError, ValueError):
                    pass
            time.sleep(0.05)
        try:
            path.rmdir()
        except OSError:
            pass
        self.path = None
        self._prepared = False


def _int(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def rlimit_notes() -> dict[str, str]:
    return {
        "cpu_seconds": "RLIMIT_CPU (per process)",
        "memory_bytes": "RLIMIT_AS (address space) plus cgroup memory.max",
        "file_size_bytes": "RLIMIT_FSIZE (per file)",
        "open_files": "RLIMIT_NOFILE",
        "processes": "RLIMIT_NPROC (per uid) plus cgroup pids.max",
        "disk": "no per-directory quota; RLIMIT_FSIZE and private tmpfs only",
    }


__all__ = ["CgroupSandbox", "rlimit_notes"]
