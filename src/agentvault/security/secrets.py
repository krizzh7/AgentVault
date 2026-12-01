"""Conservative secret and PII detection with irreversible redaction.

Design rules:

* the original matched value is never stored in a :class:`Finding` and never
  logged; findings carry only a keyed fingerprint;
* scanning is entirely local; no payload is transmitted anywhere;
* detection is best-effort, not a guarantee -- this is documented;
* credit-card candidates must pass the Luhn checksum, email/phone candidates
  are length-validated, to reduce destructive false positives.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..util.canonical import canonical_bytes

MAX_SCAN_BYTES = 4 * 1024 * 1024

SECRET = "secret"
PII = "pii"
FINANCIAL = "financial"


@dataclass(frozen=True)
class Detector:
    name: str
    pattern: re.Pattern[str]
    category: str = SECRET
    severity: str = "high"
    validate: str | None = None


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _valid_phone(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 10 <= len(digits) <= 15:
        return False
    if len(set(digits)) <= 2:
        return False
    # Reject ISO dates and dotted version strings.
    if re.fullmatch(r"\d{4}[-./]\d{2}[-./]\d{2}", value.strip()):
        return False
    return True


def _valid_secret_assignment(match: re.Match[str]) -> bool:
    value = match.group("value") if "value" in match.groupdict() else match.group(0)
    value = value.strip().strip("\"'")
    if len(value) < 8:
        return False
    lowered = value.lower()
    placeholders = {
        "changeme",
        "change-me",
        "password",
        "secret",
        "example",
        "redacted",
        "your-key-here",
        "your_key_here",
        "xxxxxxxx",
        "********",
        "none",
        "null",
        "true",
        "false",
    }
    if lowered in placeholders:
        return False
    if lowered.startswith("${") or lowered.startswith("{{"):
        return False
    return True


def _valid_private_key(match: re.Match[str]) -> bool:
    return "PRIVATE KEY" in match.group(0)


BASE_DETECTORS: tuple[Detector, ...] = (
    Detector(
        "private_key_block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r".*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        SECRET,
        "critical",
        "private_key",
    ),
    Detector("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), SECRET, "critical"),
    Detector(
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
        SECRET,
        "critical",
    ),
    Detector(
        "slack_token",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,250}\b"),
        SECRET,
        "critical",
    ),
    Detector(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        SECRET,
        "high",
    ),
    Detector(
        "bearer_token",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"),
        SECRET,
        "high",
    ),
    Detector(
        "assigned_secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret)"
            r"\b\s*[:=]\s*(?P<value>[\"']?[A-Za-z0-9._~+/-]{8,}[\"']?)"
        ),
        SECRET,
        "high",
        "secret_assignment",
    ),
    Detector(
        "password_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*(?P<value>[\"']?[^\s\"']{6,}[\"']?)"
        ),
        SECRET,
        "high",
        "secret_assignment",
    ),
    Detector(
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b"),
        PII,
        "medium",
    ),
    Detector(
        "phone_number",
        re.compile(r"(?<![\w.])\+?\(?\d[\d ()\-.]{7,18}\d(?![\w.])"),
        PII,
        "low",
        "phone",
    ),
    Detector(
        "payment_card",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
        FINANCIAL,
        "critical",
        "luhn",
    ),
)

_VALIDATORS = {
    "luhn": lambda text, match: _luhn(match.group(0)),
    "phone": lambda text, match: _valid_phone(match.group(0)),
    "secret_assignment": lambda text, match: _valid_secret_assignment(match),
    "private_key": lambda text, match: _valid_private_key(match),
}


@dataclass(frozen=True)
class Finding:
    kind: str
    category: str
    severity: str
    start: int
    end: int
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "category": self.category,
            "severity": self.severity,
            "start": self.start,
            "end": self.end,
            "fingerprint": self.fingerprint,
        }

    def __repr__(self) -> str:  # never include matched text
        return (
            f"Finding(kind={self.kind!r}, category={self.category!r}, "
            f"severity={self.severity!r}, fingerprint={self.fingerprint!r})"
        )


@dataclass
class ScanResult:
    original_length: int
    redacted_text: str
    findings: list[Finding] = field(default_factory=list)
    truncated: bool = False

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    @property
    def has_secret(self) -> bool:
        return any(f.category in (SECRET, FINANCIAL) for f in self.findings)

    @property
    def has_pii(self) -> bool:
        return any(f.category == PII for f in self.findings)

    @property
    def highest_severity(self) -> str:
        order = ["info", "low", "medium", "high", "critical"]
        if not self.findings:
            return "none"
        return max((f.severity for f in self.findings), key=order.index)

    def kinds(self) -> list[str]:
        return sorted({f.kind for f in self.findings})

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "finding_count": len(self.findings),
            "kinds": self.kinds(),
            "highest_severity": self.highest_severity,
            "has_secret": self.has_secret,
            "has_pii": self.has_pii,
            "redacted": self.has_findings,
        }


class SecretScanner:
    """Deterministic, local-only scanner. Thread-safe and cache-free."""

    def __init__(
        self,
        *,
        salt: bytes | None = None,
        extra_patterns: Iterable[dict[str, str]] = (),
    ) -> None:
        self.salt = salt or b"agentvault-default-scan-salt"
        detectors = list(BASE_DETECTORS)
        for item in extra_patterns:
            try:
                compiled = re.compile(item["pattern"])
            except re.error:
                continue
            detectors.append(
                Detector(
                    f"custom:{item['name']}",
                    compiled,
                    item.get("category", SECRET),
                    item.get("severity", "high"),
                )
            )
        self.detectors = tuple(detectors)

    def _fingerprint(self, value: str) -> str:
        return hmac.new(self.salt, value.encode("utf-8", "ignore"), hashlib.sha256).hexdigest()[:16]

    def scan(self, text: str) -> ScanResult:
        if not isinstance(text, str):
            text = str(text)
        truncated = len(text.encode("utf-8", "ignore")) > MAX_SCAN_BYTES
        scan_text = text
        if truncated:
            scan_text = text.encode("utf-8", "ignore")[:MAX_SCAN_BYTES].decode("utf-8", "ignore")

        raw: list[Finding] = []
        for detector in self.detectors:
            for match in detector.pattern.finditer(scan_text):
                if match.start() == match.end():
                    continue
                validator = detector.validate
                if validator:
                    check = _VALIDATORS.get(validator)
                    if check and not check(scan_text, match):
                        continue
                raw.append(
                    Finding(
                        kind=detector.name,
                        category=detector.category,
                        severity=detector.severity,
                        start=match.start(),
                        end=match.end(),
                        fingerprint=self._fingerprint(match.group(0)),
                    )
                )

        # Longest match wins on overlap; ties broken by severity then kind for determinism.
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        ordered = sorted(
            raw,
            key=lambda f: (-(f.end - f.start), -severity_order.get(f.severity, 0), f.kind, f.start),
        )
        selected: list[Finding] = []
        occupied: list[tuple[int, int]] = []
        for finding in ordered:
            if any(not (finding.end <= start or finding.start >= end) for start, end in occupied):
                continue
            selected.append(finding)
            occupied.append((finding.start, finding.end))
        selected.sort(key=lambda f: f.start)

        pieces: list[str] = []
        cursor = 0
        for finding in selected:
            pieces.append(scan_text[cursor : finding.start])
            pieces.append(f"<REDACTED:{finding.kind}>")
            cursor = finding.end
        pieces.append(scan_text[cursor:])
        return ScanResult(
            original_length=len(text),
            redacted_text="".join(pieces),
            findings=selected,
            truncated=truncated,
        )

    def redact(self, text: str) -> str:
        return self.scan(text).redacted_text

    def contains_secret(self, text: str) -> bool:
        return self.scan(text).has_secret


@dataclass
class OutboundDecision:
    allowed: bool
    action: str  # allow | redact | block
    payload: Any
    findings: list[Finding]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "reason": self.reason,
            "findings": [f.to_dict() for f in self.findings],
            "finding_count": len(self.findings),
        }


def _flatten(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    try:
        return canonical_bytes(payload).decode("utf-8", "replace")
    except Exception:
        return str(payload)


def inspect_outbound(
    payload: Any,
    scanner: SecretScanner,
    *,
    block_on_pii: bool = False,
    block_secrets: bool = True,
) -> OutboundDecision:
    """Mandatory pre-transmission inspection hook for integrations.

    The returned ``payload`` is always safe to transmit. High-severity secrets
    block by default; PII is redacted unless the caller asks to block it.
    """

    text = _flatten(payload)
    result = scanner.scan(text)
    if not result.findings:
        return OutboundDecision(True, "allow", payload, [], "no sensitive content detected")

    has_critical = result.highest_severity in ("critical", "high")
    if block_secrets and result.has_secret and has_critical:
        return OutboundDecision(
            False,
            "block",
            result.redacted_text,
            result.findings,
            "outbound payload contains credential-class material",
        )
    if block_on_pii and result.has_pii:
        return OutboundDecision(
            False,
            "block",
            result.redacted_text,
            result.findings,
            "outbound payload contains PII and policy requires blocking",
        )
    return OutboundDecision(
        True,
        "redact",
        result.redacted_text,
        result.findings,
        "sensitive content redacted before transmission",
    )


def safe_excerpt(text: str, scanner: SecretScanner, *, limit: int = 120) -> str:
    """Redact then truncate. The only helper UI/log code should use for content."""

    redacted = scanner.redact(text).replace("\n", " ")
    if len(redacted) <= limit:
        return redacted
    return redacted[: limit - 1] + "\u2026"
