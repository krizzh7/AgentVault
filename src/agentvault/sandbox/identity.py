"""Dedicated unprivileged execution identities.

Identities are ordinary local accounts with a non-login shell and no home
directory. Creating one is an explicit administrator action; the launcher never
creates accounts on its own and never falls back to root.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any

from ..errors import SandboxUnavailable, ValidationError
from .policy import resolve_identity

DEFAULT_NAME = "agentvault-agent"


def ensure_identity(name: str = DEFAULT_NAME, *, uid: int | None = None) -> dict[str, Any]:
    """Create the identity if missing (root only) and return its record."""

    if os.geteuid() != 0:
        raise SandboxUnavailable(
            "creating a dedicated identity requires root",
            hint="Ask an administrator to run 'agentvault sandbox identity ensure'.",
        )
    if not name or not name.replace("-", "").replace("_", "").isalnum():
        raise ValidationError("identity name may contain letters, digits, '-' and '_' only")
    try:
        return resolve_identity(name)
    except ValidationError:
        pass

    command = [
        "useradd",
        "--system",
        "--no-create-home",
        "--home-dir",
        "/nonexistent",
        "--shell",
        "/usr/sbin/nologin",
        "--comment",
        "AgentVault sandbox agent",
    ]
    if uid is not None:
        if uid <= 0 or uid > 4_000_000:
            raise ValidationError("identity uid must be between 1 and 4000000")
        command.extend(["--uid", str(uid)])
    command.append(name)
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SandboxUnavailable(f"cannot create identity: {exc}") from exc
    if result.returncode != 0:
        raise SandboxUnavailable(
            f"useradd failed for {name!r}",
            details={"stderr": (result.stderr or "")[:500]},
        )
    identity = resolve_identity(name)
    if identity["uid"] == 0:
        raise SandboxUnavailable("created identity unexpectedly resolves to uid 0")
    return identity


def describe_identity(name: str = DEFAULT_NAME) -> dict[str, Any]:
    try:
        identity = resolve_identity(name)
        return {"exists": True, **identity}
    except ValidationError as exc:
        return {"exists": False, "name": name, "detail": str(exc)}


__all__ = ["DEFAULT_NAME", "ensure_identity", "describe_identity"]
