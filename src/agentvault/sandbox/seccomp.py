"""Seccomp-BPF syscall filtering (standalone, stdlib only).

Builds a classic BPF program and installs it with
``prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)``. The default program is a
deny-list: unknown syscalls are allowed, listed syscalls return ``EPERM`` (or
kill the process). This is intentionally not an allow-list because a generic
launcher cannot know which syscalls a legitimate agent runtime needs; the
deny-list blocks the operations that escape namespaces, Landlock, or resource
limits.

Like :mod:`landlock`, this file is copied into the sandbox and must remain
standalone.
"""

from __future__ import annotations

import ctypes
import os
import platform
import subprocess
import sys
from pathlib import Path

__all__ = [
    "SeccompError",
    "apply",
    "available",
    "deny_list",
    "supported_names",
]

_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_AUDIT_ARCH_X86_64 = 0xC000003E
_AUDIT_ARCH_AARCH64 = 0xC00000B7

_BPF_LD = 0x00
_BPF_W = 0x00
_BPF_ABS = 0x20
_BPF_JMP = 0x05
_BPF_JEQ = 0x10
_BPF_K = 0x00
_BPF_RET = 0x06
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_KILL_PROCESS = 0x80000000

_LIBC = ctypes.CDLL(None, use_errno=True)


class SeccompError(RuntimeError):
    """Seccomp is unavailable or the filter could not be installed."""


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


# Syscall numbers for the calls we refuse by default. Names are stable; numbers
# differ per architecture. Only these two architectures are supported, and an
# unsupported architecture fails closed rather than silently skipping seccomp.
_X86_64 = {
    "mount": 165,
    "umount2": 166,
    "pivot_root": 155,
    "chroot": 161,
    "unshare": 272,
    "setns": 308,
    "ptrace": 101,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "kexec_load": 246,
    "kexec_file_load": 320,
    "init_module": 175,
    "finit_module": 313,
    "delete_module": 176,
    "reboot": 169,
    "swapon": 167,
    "swapoff": 168,
    "acct": 163,
    "settimeofday": 164,
    "clock_settime": 227,
    "adjtimex": 159,
    "clock_adjtime": 305,
    "sethostname": 170,
    "setdomainname": 171,
    "iopl": 172,
    "ioperm": 173,
    "create_module": 174,
    "query_module": 178,
    "nfsservctl": 180,
    "open_by_handle_at": 304,
    "name_to_handle_at": 303,
    "bpf": 321,
    "perf_event_open": 298,
    "userfaultfd": 323,
    "keyctl": 250,
    "add_key": 248,
    "request_key": 249,
    "mount_setattr": 442,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "open_tree": 428,
    "io_uring_setup": 425,
    "seccomp": 317,
    "landlock_create_ruleset": 444,
    "landlock_add_rule": 445,
    "landlock_restrict_self": 446,
    "pidfd_getfd": 438,
}

_AARCH64 = {
    "mount": 40,
    "umount2": 39,
    "pivot_root": 41,
    "chroot": 51,
    "unshare": 97,
    "setns": 268,
    "ptrace": 117,
    "process_vm_readv": 270,
    "process_vm_writev": 271,
    "kexec_load": 104,
    "kexec_file_load": 294,
    "init_module": 105,
    "finit_module": 273,
    "delete_module": 106,
    "reboot": 142,
    "swapon": 224,
    "swapoff": 225,
    "acct": 89,
    "settimeofday": 170,
    "clock_settime": 112,
    "adjtimex": 171,
    "clock_adjtime": 266,
    "sethostname": 161,
    "setdomainname": 162,
    "iopl": 152,
    "ioperm": 153,
    "create_module": 127,
    "query_module": 178,
    "nfsservctl": 180,
    "open_by_handle_at": 265,
    "name_to_handle_at": 264,
    "bpf": 280,
    "perf_event_open": 241,
    "userfaultfd": 282,
    "keyctl": 219,
    "add_key": 217,
    "request_key": 218,
    "mount_setattr": 442,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "open_tree": 428,
    "io_uring_setup": 425,
    "seccomp": 277,
    "landlock_create_ruleset": 444,
    "landlock_add_rule": 445,
    "landlock_restrict_self": 446,
    "pidfd_getfd": 438,
}

DEFAULT_DENY = (
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "unshare",
    "setns",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
    "settimeofday",
    "clock_settime",
    "clock_adjtime",
    "adjtimex",
    "sethostname",
    "setdomainname",
    "iopl",
    "ioperm",
    "open_by_handle_at",
    "name_to_handle_at",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
    "mount_setattr",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "open_tree",
    "io_uring_setup",
    "pidfd_getfd",
)


def _arch() -> tuple[str, int, dict[str, int]]:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        return "x86_64", _AUDIT_ARCH_X86_64, _X86_64
    if machine in {"aarch64", "arm64"}:
        return "aarch64", _AUDIT_ARCH_AARCH64, _AARCH64
    raise SeccompError(f"unsupported architecture for seccomp: {machine!r}")


def supported_names() -> list[str]:
    try:
        _, _, table = _arch()
    except SeccompError:
        return []
    return sorted(table)


def deny_list(names: list[str] | tuple[str, ...] | None = None) -> list[str]:
    """Validate and de-duplicate a deny-list, preserving caller order."""

    selected = list(DEFAULT_DENY if names is None else names)
    _, _, table = _arch()
    unknown = sorted({name for name in selected if name not in table})
    if unknown:
        raise SeccompError(
            "unknown syscall name(s) for this architecture: " + ", ".join(unknown)
        )
    seen: set[str] = set()
    result: list[str] = []
    for name in selected:
        if name not in seen:
            seen.add(name)
            result.append(name)
    return result


def _prog(deny_numbers: list[int], audit_arch: int, kill: bool) -> tuple[list[_SockFilter], int]:
    stmt = lambda code, k: (code, 0, 0, k)  # noqa: E731
    jump = lambda code, k, jt, jf: (code, jt, jf, k)  # noqa: E731
    program = [
        stmt(_BPF_LD | _BPF_W | _BPF_ABS, 4),  # seccomp_data.arch
        jump(_BPF_JMP | _BPF_JEQ | _BPF_K, audit_arch, 1, 0),
        stmt(_BPF_RET | _BPF_K, _SECCOMP_RET_KILL_PROCESS),
        stmt(_BPF_LD | _BPF_W | _BPF_ABS, 0),  # seccomp_data.nr
    ]
    verdict = (
        _SECCOMP_RET_KILL_PROCESS
        if kill
        else _SECCOMP_RET_ERRNO | 1  # EPERM
    )
    for number in deny_numbers:
        program.append(jump(_BPF_JMP | _BPF_JEQ | _BPF_K, number, 0, 1))
        program.append(stmt(_BPF_RET | _BPF_K, verdict))
    program.append(stmt(_BPF_RET | _BPF_K, _SECCOMP_RET_ALLOW))
    filters = [_SockFilter(code, jt, jf, k) for (code, jt, jf, k) in program]
    return filters, len(filters)


def apply(names: list[str] | tuple[str, ...] | None = None, *, kill: bool = False) -> dict:
    """Install a seccomp deny-list on the current process.

    A failure raises :class:`SeccompError`; callers must treat that as fatal and
    never execute the target.
    """

    arch_name, audit_arch, table = _arch()
    selected = deny_list(names)
    numbers = [table[name] for name in selected]
    filters, count = _prog(numbers, audit_arch, kill)
    array = (_SockFilter * count)(*filters)
    program = _SockFprog(len=count, filter=array)

    if _LIBC.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SeccompError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: errno {ctypes.get_errno()}")
    ctypes.set_errno(0)
    result = _LIBC.prctl(
        _PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(program), 0, 0
    )
    if result != 0:
        raise SeccompError(f"prctl(PR_SET_SECCOMP) failed: errno {ctypes.get_errno()}")

    filters_active = 0
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("Seccomp_filters:"):
                    filters_active = int(line.split(":", 1)[1].strip())
    except OSError:
        pass
    return {
        "enforced": True,
        "arch": arch_name,
        "denied": selected,
        "filter_count": filters_active,
        "action": "kill" if kill else "errno_eperm",
        "no_new_privs": True,
    }


def _probe() -> bool:
    """Check that a non-trivial BPF filter can actually be installed.

    The probe runs in a fresh interpreter. Forking the (possibly
    multi-threaded) controller would risk a deadlock in the child and is
    unnecessary for a capability check.
    """

    script = "import seccomp; seccomp.apply(['mount'], kill=False)"
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parent)
    try:
        result = subprocess.run(
            [sys.executable, "-c", script],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def available() -> bool:
    try:
        _arch()
    except SeccompError:
        return False
    return _probe()


if __name__ == "__main__":  # pragma: no cover - diagnostic helper
    import json

    if not available():
        print(json.dumps({"available": False}))
        raise SystemExit(1)
    print(json.dumps({"available": True, "deny": deny_list()}))
