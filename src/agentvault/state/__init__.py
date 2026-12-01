"""Deterministic state locking."""

from __future__ import annotations

from .manager import StateManager, collect_files, diff_file_entries
from .protocol import PROTOCOL, PROTOCOL_VERSION, integrity_of, seal, validate_document

__all__ = [
    "PROTOCOL",
    "PROTOCOL_VERSION",
    "StateManager",
    "collect_files",
    "diff_file_entries",
    "integrity_of",
    "seal",
    "validate_document",
]
