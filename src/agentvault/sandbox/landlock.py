"""Landlock filesystem confinement (standalone, stdlib only).

This module is deliberately free of package imports because the same file is
copied into the sandbox and imported by the jail before the target executes.
It uses the kernel Landlock syscalls through ``ctypes``; there is no external
dependency and no privileged helper.

Landlock is an *allow-list* LSM. A rule grants access to an inode hierarchy;
anything not covered by a rule is denied. The ruleset is applied to the calling
thread and inherited across ``execve`` and ``fork``. It cannot be removed once
applied, which is why the jail applies it after all mounts are in place and
immediately before executing the untrusted command.
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys

__all__ = [
    "LandlockError",
    "abi_version",
    "apply",
    "supported",
]

# x86_64 and aarch64 share these syscall numbers only by coincidence for some
# calls; the numbers below are the per-architecture values.
_SYSCALLS = {
    "x86_64": (444, 445, 446),
    "aarch64": (444, 445, 446),
}

# Landlock access rights (uapi/linux/landlock.h).
_EXECUTE = 1 << 0
_WRITE_FILE = 1 << 1
_READ_FILE = 1 << 2
_READ_DIR = 1 << 3
_REMOVE_DIR = 1 << 4
_REMOVE_FILE = 1 << 5
_MAKE_CHAR = 1 << 6
_MAKE_DIR = 1 << 7
_MAKE_REG = 1 << 8
_MAKE_SOCK = 1 << 9
_MAKE_FIFO = 1 << 10
_MAKE_BLOCK = 1 << 11
_MAKE_SYM = 1 << 12
_REFER = 1 << 13
_TRUNCATE = 1 << 14

_READ = _READ_FILE | _READ_DIR
_EXEC = _EXECUTE | _READ
# Rights that are meaningful on a non-directory inode. Landlock rejects
# directory-only rights (MAKE_*, REMOVE_*, REFER, READ_DIR) when the rule
# targets a regular file or device, so single-file rules are masked.
_FILE_RIGHTS = _EXECUTE | _WRITE_FILE | _READ_FILE | _TRUNCATE
_WRITE = (
    _WRITE_FILE
    | _READ
    | _REMOVE_DIR
    | _REMOVE_FILE
    | _MAKE_DIR
    | _MAKE_REG
    | _MAKE_SOCK
    | _MAKE_FIFO
    | _MAKE_SYM
    | _TRUNCATE
)

_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38
_LIBC = ctypes.CDLL(None, use_errno=True)


class LandlockError(RuntimeError):
    """Landlock is unavailable or a ruleset could not be applied."""


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    # struct landlock_path_beneath_attr is packed: u64 + s32.
    _pack_ = 1
    _layout_ = "ms"
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _arch() -> str:
    machine = (os.uname().machine or "").lower()
    if machine in {"x86_64", "amd64"}:
        return "x86_64"
    if machine in {"aarch64", "arm64"}:
        return "aarch64"
    raise LandlockError(f"unsupported architecture for Landlock: {machine!r}")


def _syscalls() -> tuple[int, int, int]:
    return _SYSCALLS[_arch()]


def abi_version() -> int:
    """Return the Landlock ABI version, or 0 when the kernel lacks Landlock."""

    create, _, _ = _syscalls()
    ctypes.set_errno(0)
    result = int(
        _LIBC.syscall(
            ctypes.c_long(create),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
            ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION),
        )
    )
    if result < 0:
        return 0
    return result


def supported() -> bool:
    try:
        return abi_version() > 0
    except LandlockError:
        return False


def _handled_mask(abi: int) -> int:
    mask = (1 << 13) - 1  # ABI 1: EXECUTE .. MAKE_SYM
    if abi >= 2:
        mask |= _REFER
    if abi >= 3:
        mask |= _TRUNCATE
    # Later ABIs add ioctl_dev (bit 15). We deliberately do not handle it:
    # scope is filesystem confinement, and unhandled rights stay unrestricted
    # rather than silently implying a guarantee we do not test.
    return mask


def _access_for(rule: dict) -> int:
    access = str(rule.get("access", "read"))
    if access == "read":
        return _READ
    if access == "execute":
        return _EXEC
    if access == "write":
        return _WRITE
    if access == "read_write":
        return _WRITE | _EXEC
    raise LandlockError(f"unknown Landlock access mode: {access!r}")


def apply(rules: list[dict]) -> dict:
    """Apply a Landlock ruleset to the current process.

    ``rules`` is a list of ``{"path": str, "access": "read"|"write"|"execute"}``.
    Every path must exist. Returns a small report used by the jail/audit.
    """

    abi = abi_version()
    if abi <= 0:
        raise LandlockError("kernel does not support Landlock")
    create, add_rule, restrict_self = _syscalls()
    handled = _handled_mask(abi)

    ctypes.set_errno(0)
    if _LIBC.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        errno = ctypes.get_errno()
        raise LandlockError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: errno {errno}")

    attr = _RulesetAttr(handled_access_fs=handled)
    ctypes.set_errno(0)
    ruleset_fd = int(
        _LIBC.syscall(
            ctypes.c_long(create),
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        errno = ctypes.get_errno()
        raise LandlockError(f"landlock_create_ruleset failed: errno {errno}")

    applied: list[dict] = []
    try:
        for rule in rules:
            path = str(rule.get("path", ""))
            if not path:
                continue
            allowed = _access_for(rule) & handled
            if not allowed:
                continue
            try:
                parent_fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except OSError:
                # Missing optional paths are not granted. This is fail-closed:
                # the path simply remains inaccessible inside the sandbox.
                continue
            try:
                try:
                    is_directory = stat.S_ISDIR(os.fstat(parent_fd).st_mode)
                except OSError:
                    is_directory = False
                if not is_directory:
                    allowed &= _FILE_RIGHTS
                if not allowed:
                    continue
                beneath = _PathBeneathAttr(allowed_access=allowed, parent_fd=parent_fd)
                ctypes.set_errno(0)
                result = int(
                    _LIBC.syscall(
                        ctypes.c_long(add_rule),
                        ctypes.c_int(ruleset_fd),
                        ctypes.c_int(_LANDLOCK_RULE_PATH_BENEATH),
                        ctypes.byref(beneath),
                        ctypes.c_uint32(0),
                    )
                )
                if result != 0:
                    errno = ctypes.get_errno()
                    raise LandlockError(
                        f"landlock_add_rule failed for {path!r}: errno {errno}"
                    )
                applied.append({"path": path, "access": str(rule.get("access", "read"))})
            finally:
                os.close(parent_fd)

        ctypes.set_errno(0)
        result = int(
            _LIBC.syscall(
                ctypes.c_long(restrict_self),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint32(0),
            )
        )
        if result != 0:
            errno = ctypes.get_errno()
            raise LandlockError(f"landlock_restrict_self failed: errno {errno}")
    finally:
        os.close(ruleset_fd)

    return {
        "enforced": True,
        "abi": abi,
        "rules": len(applied),
        "paths": applied,
        "handled_access_fs": handled,
        "no_new_privs": True,
    }


if __name__ == "__main__":  # pragma: no cover - diagnostic helper
    print(f"landlock abi={abi_version()} arch={_arch()} pid={os.getpid()}")
    sys.exit(0 if supported() else 1)
