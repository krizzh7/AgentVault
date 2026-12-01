"""In-memory representation, integrity sealing and validation of state.lock.json."""

from __future__ import annotations

import copy
import json
from importlib.resources import files
from typing import Any, Callable

from .. import __protocol_version__
from ..config import Config
from ..errors import IntegrityError, ValidationError
from ..util.canonical import (
    CANONICALIZATION,
    ZERO_DIGEST,
    digest,
    digest_bytes,
    is_digest,
    loads_strict,
    pretty_bytes,
)
from ..util.ids import new_id
from ..util.time import now_iso, parse_iso
from ..validation.jsonschema_lite import validate_instance

PROTOCOL = "agentvault.state.lock"
PROTOCOL_VERSION = __protocol_version__


def _schema() -> dict[str, Any]:
    resource = files("agentvault").joinpath("schemas/state.lock.schema.json")
    return json.loads(resource.read_text(encoding="utf-8"))


STATE_SCHEMA: dict[str, Any] = _schema()

Migration = Callable[[dict[str, Any]], dict[str, Any]]
_MIGRATIONS: dict[tuple[str, str], Migration] = {}


def register_migration(source: str, target: str, fn: Migration) -> None:
    """Register a protocol migration.

    AgentVault ships with protocol 1.0 only; the registry and tests exist so a
    future 1.x -> 2.x change has a deterministic, validated upgrade path rather
    than silent reinterpretation of old documents.
    """

    if not source or not target or source == target:
        raise ValueError("migration versions must be distinct non-empty strings")
    _MIGRATIONS[(source, target)] = fn


def migrate_document(
    doc: dict[str, Any], *, target: str = PROTOCOL_VERSION
) -> tuple[dict[str, Any], list[str]]:
    current = str(doc.get("protocol_version", ""))
    applied: list[str] = []
    working = copy.deepcopy(doc)
    seen: set[str] = set()
    while current != target:
        if current in seen:
            raise ValidationError("cyclic protocol migration path")
        seen.add(current)
        step = next(((s, d) for (s, d) in _MIGRATIONS if s == current), None)
        if step is None:
            raise ValidationError(
                f"no migration path from protocol {current!r} to {target!r}",
                hint="Upgrade AgentVault, or export the state and migrate it manually.",
            )
        source, destination = step
        working = _MIGRATIONS[(source, destination)](working)
        working["protocol_version"] = destination
        working = seal(working)
        applied.append(f"{source}->{destination}")
        current = destination
    return working, applied


def compute_integrity(doc: dict[str, Any]) -> str:
    body = {key: value for key, value in doc.items() if key != "integrity"}
    return digest(body)


def seal(doc: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with a freshly computed integrity block."""

    sealed = copy.deepcopy({key: value for key, value in doc.items() if key != "integrity"})
    sealed["integrity"] = {
        "algorithm": "sha256",
        "canonicalization": CANONICALIZATION,
        "digest": compute_integrity(sealed),
    }
    return sealed


def integrity_of(doc: dict[str, Any]) -> str:
    block = doc.get("integrity")
    if not isinstance(block, dict):
        return ""
    return str(block.get("digest", ""))


def to_bytes(doc: dict[str, Any]) -> bytes:
    return pretty_bytes(doc)


def load_document_bytes(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("state file is not valid UTF-8") from exc
    try:
        doc = loads_strict(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"state file is not valid JSON: {exc}") from exc
    except ValueError as exc:
        raise ValidationError(f"state file is ambiguous JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValidationError("state file must contain a JSON object")
    return doc


def validate_document(doc: Any, *, require_integrity: bool = True) -> list[str]:
    """Schema + structural + integrity validation. Returns all errors."""

    if not isinstance(doc, dict):
        return ["state document must be a JSON object"]
    errors = validate_instance(doc, STATE_SCHEMA)
    if doc.get("protocol") != PROTOCOL:
        errors.append(f"protocol must be {PROTOCOL!r}")
    if errors:
        # Do not attempt deeper structural checks on a malformed document.
        return errors
    if require_integrity:
        block = doc.get("integrity", {})
        if block.get("canonicalization") != CANONICALIZATION:
            errors.append(f"unsupported canonicalization: {block.get('canonicalization')!r}")
        recomputed = compute_integrity(doc)
        if block.get("digest") != recomputed:
            errors.append(
                "integrity digest mismatch: the state file was modified after it was sealed"
            )
    version = doc.get("state_version")
    parent = doc.get("parent_state_hash")
    if version == 1 and parent is not None:
        errors.append("state_version 1 must have a null parent_state_hash")
    if isinstance(version, int) and version > 1 and not is_digest(parent):
        errors.append("state_version > 1 requires a sha256 parent_state_hash")

    file_paths = [entry.get("path") for entry in doc.get("files", [])]
    if file_paths != sorted(file_paths):
        errors.append("files must be sorted by path for deterministic representation")
    if len(file_paths) != len(set(file_paths)):
        errors.append("files contains duplicate paths")

    for collection, id_field in (
        ("verified_decisions", "id"),
        ("unverified_claims", "id"),
        ("evidence", "id"),
        ("constraints", "id"),
        ("handoffs", "id"),
    ):
        ids = [item.get(id_field) for item in doc.get(collection, [])]
        if len(ids) != len(set(ids)):
            errors.append(f"{collection} contains duplicate identifiers")

    try:
        created = parse_iso(doc["created_at"])
        updated = parse_iso(doc["updated_at"])
        if updated < created:
            errors.append("updated_at must not be earlier than created_at")
    except (KeyError, ValueError):
        errors.append("created_at/updated_at are not valid timestamps")

    budget = doc.get("budget", {})
    consumed = budget.get("consumed", {})
    if isinstance(budget.get("steps_remaining"), int) and isinstance(consumed.get("steps"), int):
        if consumed["steps"] < 0:
            errors.append("budget consumed values cannot be negative")
    return errors


def require_valid_document(doc: Any, *, require_integrity: bool = True) -> dict[str, Any]:
    errors = validate_document(doc, require_integrity=require_integrity)
    if errors:
        raise IntegrityError(
            "state.lock.json failed validation",
            details={"errors": errors[:20]},
        )
    return doc


def initial_document(config: Config, *, audit_head: str, audit_count: int) -> dict[str, Any]:
    now = now_iso()
    doc: dict[str, Any] = {
        "protocol": PROTOCOL,
        "protocol_version": config.state.protocol_version,
        "project": {"id": config.project_id, "name": config.project_name},
        "state_version": 1,
        "parent_state_hash": None,
        "created_at": now,
        "updated_at": now,
        "locked": False,
        "lock": None,
        "files": [],
        "verified_decisions": [],
        "unverified_claims": [],
        "evidence": [],
        "constraints": [],
        "agents": [],
        "handoffs": [],
        "pending_changes": [],
        "approved_changes": [],
        "budget": {
            "tokens_remaining": config.monitoring.max_tokens,
            "cost_remaining_usd": config.monitoring.max_cost_usd,
            "steps_remaining": config.monitoring.max_steps,
            "consumed": {"tokens": 0, "cost_usd": 0.0, "steps": 0},
        },
        "audit": {"head_hash": audit_head, "event_count": audit_count},
        "rollback": None,
        "origin": {"kind": "created", "source_digest": None, "note": None},
        "integrity": {
            "algorithm": "sha256",
            "canonicalization": CANONICALIZATION,
            "digest": ZERO_DIGEST,
        },
    }
    return seal(doc)


def compact_summary(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "project": doc.get("project", {}),
        "state_version": doc.get("state_version"),
        "locked": doc.get("locked"),
        "files": len(doc.get("files", [])),
        "verified_decisions": len(doc.get("verified_decisions", [])),
        "unverified_claims": len(doc.get("unverified_claims", [])),
        "agents": len(doc.get("agents", [])),
        "integrity": integrity_of(doc),
        "updated_at": doc.get("updated_at"),
    }


def digest_matches(doc: dict[str, Any], expected: str) -> bool:
    return is_digest(expected) and compute_integrity(doc) == expected


def state_digest_bytes(doc: dict[str, Any]) -> str:
    return digest_bytes(to_bytes(doc))
