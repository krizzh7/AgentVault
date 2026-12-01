"""SQLite storage with explicit transactions and an append-only audit table."""

from __future__ import annotations

from .db import Database, SCHEMA_VERSION

__all__ = ["Database", "SCHEMA_VERSION"]
