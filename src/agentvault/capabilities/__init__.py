"""Capability leases and per-agent resource identity.

The capability layer is the authorisation boundary between a controller and an
agent. An agent may only perform an operation while it holds a live lease that
names the operation and contains it inside the parent lease's scope. Leases are
issued, delegated and revoked by human or system principals only.
"""

from .manager import CapabilityManager, lease_binding

__all__ = ["CapabilityManager", "lease_binding"]
