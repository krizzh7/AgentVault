"""Environment-variable lookup with the AgentVault prefix.

Earlier builds used the ``INVARIANT_*`` prefix. The documented prefix is now
``AGENTVAULT_*``; the legacy names remain supported as a fallback so existing
deployments do not break silently.
"""

from __future__ import annotations

import os


def env_value(name: str, *, environ: dict[str, str] | None = None) -> str | None:
    env = os.environ if environ is None else environ
    value = env.get(f"AGENTVAULT_{name}")
    if value is not None:
        return value
    return env.get(f"INVARIANT_{name}")


def env_flag(name: str, *, environ: dict[str, str] | None = None) -> bool:
    return env_value(name, environ=environ) == "1"
