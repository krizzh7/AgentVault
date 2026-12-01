"""Deterministic JSON canonicalisation and hashing.

Every integrity hash in AgentVault is computed over UTF-8 encoded, compact,
RFC 8785-style JSON with lexicographically sorted keys. ``json.dumps`` with
``sort_keys=True`` and ``separators=(",", ":")`` is deterministic for the value
types we allow (no floats in hashed protocol documents).
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from ..errors import ValidationError

DIGEST_PREFIX = "sha256:"
CANONICALIZATION = "agentvault-c14n-v1"
ZERO_DIGEST = DIGEST_PREFIX + ("0" * 64)


class DuplicateKeyError(ValueError):
    """Raised when a JSON object repeats a key."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def loads_strict(text: str) -> Any:
    """Parse JSON, rejecting duplicate keys and NaN/Infinity.

    Duplicate keys are a real ambiguity risk in signed or hashed documents:
    two parsers can disagree about which value is authoritative.
    """

    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_constant,
    )


def canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"value is not canonically serialisable: {exc}") from exc


def pretty_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_bytes(data: bytes) -> str:
    return DIGEST_PREFIX + sha256_hex(data)


def digest(value: Any) -> str:
    return digest_bytes(canonical_bytes(value))


def content_digest(text: str) -> str:
    return digest_bytes(text.encode("utf-8"))


def is_digest(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith(DIGEST_PREFIX):
        return False
    hexpart = value[len(DIGEST_PREFIX) :]
    return len(hexpart) == 64 and all(c in "0123456789abcdef" for c in hexpart)


def short(value: str, length: int = 12) -> str:
    raw = value[len(DIGEST_PREFIX) :] if value.startswith(DIGEST_PREFIX) else value
    return raw[:length]


def approximately_equal_number(a: float, b: float, *, rel: float = 1e-9) -> bool:
    """Used by config parsing for a friendly float sanity check."""

    if math.isnan(a) or math.isnan(b):
        return False
    return abs(a - b) <= rel * max(1.0, abs(a), abs(b))
