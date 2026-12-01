"""Identifier generation and actor-principal parsing.

Actors are strings with an explicit trust domain:

    agent:planner
    human:alice
    system:validator

There is deliberately no way for an agent principal to become a human one.
"""

from __future__ import annotations

import re
import secrets
import unicodedata

from ..errors import ValidationError

ACTOR_RE = re.compile(r"^(agent|human|system):[a-z0-9][a-z0-9._-]{0,63}$")
ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,15}_[a-zA-Z0-9]{6,64}$")


def new_id(prefix: str, *, bytes_count: int = 12) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9]{1,15}", prefix):
        raise ValueError(f"invalid id prefix: {prefix!r}")
    return f"{prefix}_{secrets.token_hex(bytes_count)}"


def validate_id(value: str, *, prefix: str | None = None, field: str = "id") -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValidationError(f"{field} is not a valid AgentVault identifier: {value!r}")
    if prefix and not value.startswith(prefix + "_"):
        raise ValidationError(f"{field} must start with {prefix!r}")
    return value


def validate_actor(actor: str, *, field: str = "actor") -> str:
    if not isinstance(actor, str) or not ACTOR_RE.fullmatch(actor):
        raise ValidationError(
            f"{field} must look like agent:name, human:name, or system:name; got {actor!r}"
        )
    return actor


def actor_kind(actor: str) -> str:
    validate_actor(actor)
    return actor.split(":", 1)[0]


def is_agent(actor: str) -> bool:
    return actor_kind(actor) == "agent"


def is_human(actor: str) -> bool:
    return actor_kind(actor) == "human"


def system_actor() -> str:
    return "system:validator"


def human_actor(name: str | None = None) -> str:
    return f"human:{slugify(name or 'operator')}"


def slugify(value: str) -> str:
    normalised = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9._-]+", "-", normalised.lower()).strip("-._")
    return (slug or "operator")[:64]


def validate_agent_name(name: str) -> str:
    slug = slugify(name)
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", slug):
        raise ValidationError(f"invalid agent name: {name!r}")
    return slug


def agent_actor(name: str) -> str:
    return f"agent:{validate_agent_name(name)}"
