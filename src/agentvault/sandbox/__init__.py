"""OS-level sandbox enforcement.

The public entry points are the trusted launcher and capability reporting. The
individual kernel adapters (Landlock, seccomp, cgroups, network) are imported
lazily so ``agentvault sandbox doctor`` still works when one primitive is
missing.
"""

from __future__ import annotations

__all__ = [
    "SandboxLauncher",
    "build_plan",
    "capability_report",
    "load_policy",
    "resolve_identity",
]


def __getattr__(name: str):
    if name == "SandboxLauncher":
        from .launcher import SandboxLauncher

        return SandboxLauncher
    if name == "build_plan":
        from .policy import build_plan

        return build_plan
    if name == "load_policy":
        from .policy import load_policy

        return load_policy
    if name == "resolve_identity":
        from .policy import resolve_identity

        return resolve_identity
    if name == "capability_report":
        from .capabilities import capability_report

        return capability_report
    raise AttributeError(name)
