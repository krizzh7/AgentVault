"""Evidence verification.

A successful HTTP request is evidence of reachability, not proof that a claim
is true. AgentVault therefore distinguishes:

* ``verified_content_match`` -- fetched content matches the declared SHA-256;
* ``reachable_unverified``    -- endpoint answered but nothing was matched;
* ``unverified_offline``      -- network verification disabled (the default);
* ``declared``                -- a human/source declared it; never "verified";
* ``unreachable`` / ``unsafe_url`` / ``invalid``.

Only the first two are hash-backed. ``verified_content_match`` still says
nothing about whether the source is trustworthy or the claim is correct.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..config import Config
from ..errors import ValidationError
from ..security.network import FetchResult, fetch_url
from ..util.fs import is_within, safe_project_path
from ..util.ids import new_id
from ..util.time import now_iso

EVIDENCE_KINDS = {"url", "file", "document", "human_statement"}
VERIFIED_STATUSES = {"verified_content_match", "verified_file_hash"}


@dataclass
class EvidenceCheck:
    kind: str
    ref: str
    status: str
    detail: str
    http_status: int | None = None
    final_url: str | None = None
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    reachable: bool = False
    verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ref": self.ref,
            "status": self.status,
            "detail": self.detail,
            "http_status": self.http_status,
            "final_url": self.final_url,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "reachable": self.reachable,
            "verified": self.verified,
        }


@dataclass
class EvidenceReport:
    checks: list[EvidenceCheck] = field(default_factory=list)

    @property
    def verified_count(self) -> int:
        return sum(1 for check in self.checks if check.verified)

    @property
    def declared_count(self) -> int:
        return sum(1 for check in self.checks if check.status.startswith("declared"))

    @property
    def unverified_count(self) -> int:
        return len(self.checks) - self.verified_count - self.declared_count

    @property
    def fully_verified(self) -> bool:
        return bool(self.checks) and all(check.verified for check in self.checks)

    @property
    def any_verified(self) -> bool:
        return self.verified_count > 0

    @property
    def all_hash_backed_or_declared(self) -> bool:
        return all(check.verified or check.status.startswith("declared") for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "checks": [check.to_dict() for check in self.checks],
            "verified_count": self.verified_count,
            "declared_count": self.declared_count,
            "unverified_count": self.unverified_count,
            "fully_verified": self.fully_verified,
            "any_verified": self.any_verified,
            "all_hash_backed_or_declared": self.all_hash_backed_or_declared,
        }


class EvidenceVerifier:
    def __init__(
        self,
        config: Config,
        *,
        fetcher: Callable[..., FetchResult] | None = None,
        offline: bool | None = None,
    ) -> None:
        self.config = config
        self.fetcher = fetcher or fetch_url
        self.offline = offline

    def verify(self, evidence: list[dict[str, Any]]) -> EvidenceReport:
        report = EvidenceReport()
        for item in evidence:
            report.checks.append(self._verify_one(item))
        return report

    def _verify_one(self, item: dict[str, Any]) -> EvidenceCheck:
        if not isinstance(item, dict):
            return EvidenceCheck("invalid", "", "invalid", "evidence item must be an object")
        kind = str(item.get("kind", ""))
        ref = str(item.get("ref", ""))
        expected = item.get("sha256")
        if kind not in EVIDENCE_KINDS:
            return EvidenceCheck(kind or "missing", ref, "invalid", "unknown evidence kind")
        if not ref or len(ref) > 2048:
            return EvidenceCheck(kind, ref, "invalid", "evidence reference is missing or too long")
        if expected is not None and (
            not isinstance(expected, str)
            or len(expected) != 64
            or any(c not in "0123456789abcdef" for c in expected.lower())
        ):
            return EvidenceCheck(kind, ref, "invalid", "expected sha256 must be 64 hex characters")

        if kind == "url":
            return self._verify_url(ref, expected)
        if kind == "file":
            return self._verify_file(ref, expected)
        if kind == "human_statement":
            return EvidenceCheck(
                kind,
                ref,
                "declared_human",
                "declared by a human; recorded, not independently verified",
            )
        return EvidenceCheck(
            kind,
            ref,
            "declared",
            "declared document reference; not independently verified",
            expected_sha256=expected,
        )

    def _verify_url(self, ref: str, expected: str | None) -> EvidenceCheck:
        network_enabled = self.config.network.enabled if self.offline is None else not self.offline
        if not network_enabled:
            return EvidenceCheck(
                "url",
                ref,
                "unverified_offline",
                "network evidence verification is disabled",
                expected_sha256=expected,
            )
        result = self.fetcher(
            ref,
            timeout=self.config.network.timeout_seconds,
            max_redirects=self.config.network.max_redirects,
            max_bytes=self.config.network.max_bytes,
            allow_hosts=self.config.network.allow_hosts,
        )
        if not result.reachable:
            return EvidenceCheck(
                "url",
                ref,
                "unreachable",
                result.error or "endpoint was not reachable",
                expected_sha256=expected,
            )
        if result.status is not None and not 200 <= result.status < 300:
            return EvidenceCheck(
                "url",
                ref,
                "unreachable",
                f"HTTP status {result.status} is not a successful response",
                http_status=result.status,
                final_url=result.final_url,
                expected_sha256=expected,
            )
        if expected and result.sha256 == expected.lower():
            return EvidenceCheck(
                "url",
                ref,
                "verified_content_match",
                "fetched content matches the declared SHA-256 (reachability is not truth)",
                http_status=result.status,
                final_url=result.final_url,
                expected_sha256=expected,
                actual_sha256=result.sha256,
                reachable=True,
                verified=True,
            )
        return EvidenceCheck(
            "url",
            ref,
            "reachable_unverified",
            "endpoint answered but content did not match a declared digest",
            http_status=result.status,
            final_url=result.final_url,
            expected_sha256=expected,
            actual_sha256=result.sha256,
            reachable=True,
        )

    def _verify_file(self, ref: str, expected: str | None) -> EvidenceCheck:
        try:
            path = safe_project_path(self.config.root, ref, must_exist=True)
        except ValidationError as exc:
            return EvidenceCheck("file", ref, "invalid", str(exc), expected_sha256=expected)
        if path.is_symlink() or not path.is_file():
            return EvidenceCheck(
                "file", ref, "invalid", "evidence file must be a regular file, not a symlink"
            )
        if not is_within(path, self.config.root):
            return EvidenceCheck("file", ref, "invalid", "file escapes the project root")
        size = path.stat().st_size
        if size > self.config.state.max_file_bytes:
            return EvidenceCheck("file", ref, "invalid", "evidence file is too large")
        h = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                h.update(chunk)
        actual = h.hexdigest()
        if expected and actual == expected.lower():
            return EvidenceCheck(
                "file",
                ref,
                "verified_file_hash",
                "file content matches the declared SHA-256",
                expected_sha256=expected,
                actual_sha256=actual,
                reachable=True,
                verified=True,
            )
        return EvidenceCheck(
            "file",
            ref,
            "reachable_unverified",
            "file exists but its hash does not match a declared digest",
            expected_sha256=expected,
            actual_sha256=actual,
            reachable=True,
        )


def normalise_evidence(raw: Any, *, max_items: int) -> list[dict[str, Any]]:
    """Validate the shape of agent-supplied evidence before verification."""

    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValidationError("evidence must be an array")
    if len(raw) > max_items:
        raise ValidationError(f"at most {max_items} evidence items are allowed")
    clean: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValidationError(f"evidence[{index}] must be an object")
        kind = item.get("kind")
        ref = item.get("ref")
        sha = item.get("sha256")
        note = item.get("note")
        if kind not in EVIDENCE_KINDS:
            raise ValidationError(
                f"evidence[{index}].kind must be one of {sorted(EVIDENCE_KINDS)}"
            )
        if not isinstance(ref, str) or not ref.strip() or len(ref) > 2048:
            raise ValidationError(f"evidence[{index}].ref must be a non-empty string")
        if sha is not None and (
            not isinstance(sha, str)
            or len(sha) != 64
            or any(c not in "0123456789abcdef" for c in sha.lower())
        ):
            raise ValidationError(f"evidence[{index}].sha256 must be 64 hex characters")
        if note is not None and (not isinstance(note, str) or len(note) > 500):
            raise ValidationError(f"evidence[{index}].note must be <= 500 characters")
        clean.append(
            {
                "kind": kind,
                "ref": ref.strip(),
                "sha256": sha.lower() if isinstance(sha, str) else None,
                "note": note,
            }
        )
    return clean


def evidence_reference(check: EvidenceCheck) -> dict[str, Any]:
    """Convert a check into a state.lock evidence reference (no raw content)."""

    return {
        "id": new_id("ev"),
        "kind": check.kind,
        "ref": check.ref[:2048],
        "sha256": check.actual_sha256 or check.expected_sha256,
        "status": check.status,
        "captured_at": now_iso(),
        "note": check.detail[:500],
    }


def project_path_is_safe(root: Path, relative: str) -> bool:
    from ..util.fs import safe_project_path

    try:
        safe_project_path(root, relative)
        return True
    except ValidationError:
        return False
