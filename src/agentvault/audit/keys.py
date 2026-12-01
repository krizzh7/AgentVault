"""Ed25519 audit keys, stored outside the project with 0600 permissions."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path

from ..errors import ConfigError, NotFoundError
from ..util.fs import atomic_write_bytes, ensure_private_dir, ensure_private_file
from ..util.time import now_iso

try:  # optional dependency
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    CRYPTO_AVAILABLE = True
except Exception:  # pragma: no cover - exercised by an environment without cryptography
    CRYPTO_AVAILABLE = False
    serialization = None  # type: ignore[assignment]
    Ed25519PrivateKey = None  # type: ignore[assignment]
    Ed25519PublicKey = None  # type: ignore[assignment]

KEY_ID_RE = re.compile(r"^key_[0-9a-f]{16}$")
ACTIVE_FILE = "active"


@dataclass(frozen=True)
class KeyInfo:
    key_id: str
    created_at: str
    active: bool
    public_key_pem: str

    def to_dict(self) -> dict:
        return {
            "key_id": self.key_id,
            "alg": "ed25519",
            "created_at": self.created_at,
            "active": self.active,
            "public_key_pem": self.public_key_pem,
        }


def require_crypto() -> None:
    if not CRYPTO_AVAILABLE:
        raise ConfigError(
            "Ed25519 support is not installed",
            hint="Install the optional dependency: pip install 'agentvault-agentvault[crypto]'",
        )


class KeyStore:
    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory).expanduser().resolve()

    def ensure(self) -> None:
        ensure_private_dir(self.directory)

    def _path(self, key_id: str, suffix: str) -> Path:
        if not KEY_ID_RE.fullmatch(key_id):
            raise ConfigError(f"invalid key id: {key_id!r}")
        return self.directory / f"{key_id}.{suffix}"

    def _check_private_permissions(self, path: Path) -> None:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ConfigError(
                f"private key {path} has insecure permissions {oct(mode)}",
                hint="Run: chmod 600 <key file>",
            )

    def active_key_id(self) -> str | None:
        marker = self.directory / ACTIVE_FILE
        if not marker.is_file():
            return None
        key_id = marker.read_text(encoding="utf-8").strip()
        if not KEY_ID_RE.fullmatch(key_id):
            raise ConfigError(f"active key marker is corrupt: {marker}")
        return key_id

    def set_active(self, key_id: str) -> None:
        if not self._path(key_id, "pub").is_file():
            raise NotFoundError(f"unknown key: {key_id}")
        atomic_write_bytes(self.directory / ACTIVE_FILE, (key_id + "\n").encode(), mode=0o600)

    def generate(self, *, activate: bool = True) -> KeyInfo:
        require_crypto()
        self.ensure()
        private_key = Ed25519PrivateKey.generate()
        key_id = "key_" + secrets.token_hex(8)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_path = self._path(key_id, "key")
        pub_path = self._path(key_id, "pub")
        atomic_write_bytes(key_path, private_pem, mode=0o600)
        atomic_write_bytes(pub_path, public_pem, mode=0o644)
        ensure_private_file(key_path)
        meta = {
            "key_id": key_id,
            "alg": "ed25519",
            "created_at": now_iso(),
        }
        atomic_write_bytes(
            self._path(key_id, "json"),
            json.dumps(meta, sort_keys=True, indent=2).encode() + b"\n",
            mode=0o600,
        )
        if activate:
            self.set_active(key_id)
        return KeyInfo(
            key_id=key_id,
            created_at=meta["created_at"],
            active=activate or self.active_key_id() == key_id,
            public_key_pem=public_pem.decode(),
        )

    def list_keys(self) -> list[KeyInfo]:
        if not self.directory.is_dir():
            return []
        active = self.active_key_id()
        keys: list[KeyInfo] = []
        for path in sorted(self.directory.glob("key_*.json")):
            try:
                meta = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            key_id = str(meta.get("key_id", ""))
            if not KEY_ID_RE.fullmatch(key_id):
                continue
            pub_path = self._path(key_id, "pub")
            public_pem = pub_path.read_text(encoding="utf-8") if pub_path.is_file() else ""
            keys.append(
                KeyInfo(
                    key_id=key_id,
                    created_at=str(meta.get("created_at", "")),
                    active=key_id == active,
                    public_key_pem=public_pem,
                )
            )
        return keys

    def load_private(self, key_id: str | None = None) -> tuple[str, "Ed25519PrivateKey"]:
        require_crypto()
        resolved = key_id or self.active_key_id()
        if not resolved:
            raise NotFoundError(
                "no active audit key",
                hint="Run 'agentvault audit keys generate'.",
            )
        path = self._path(resolved, "key")
        if not path.is_file():
            raise NotFoundError(f"private key not found: {path}")
        self._check_private_permissions(path)
        data = path.read_bytes()
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as exc:
            raise ConfigError(f"cannot load private key {path}: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ConfigError(f"key {resolved} is not an Ed25519 key")
        return resolved, key

    def load_public(self, key_id: str) -> "Ed25519PublicKey":
        require_crypto()
        path = self._path(key_id, "pub")
        if not path.is_file():
            raise NotFoundError(f"public key not found: {path}")
        try:
            key = serialization.load_pem_public_key(path.read_bytes())
        except Exception as exc:
            raise ConfigError(f"cannot load public key {path}: {exc}") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise ConfigError(f"key {key_id} is not an Ed25519 key")
        return key

    def sign(self, data: bytes, key_id: str | None = None) -> tuple[str, str]:
        resolved, key = self.load_private(key_id)
        signature = key.sign(data)
        return resolved, base64.b64encode(signature).decode("ascii")

    def verify(self, key_id: str, data: bytes, signature_b64: str) -> bool:
        try:
            key = self.load_public(key_id)
            signature = base64.b64decode(signature_b64, validate=True)
            key.verify(signature, data)
            return True
        except (NotFoundError, ConfigError, ValueError):
            return False
        except Exception:
            return False

    def rotate(self) -> tuple[str | None, KeyInfo]:
        previous = self.active_key_id()
        info = self.generate(activate=True)
        return previous, info


def key_dir_permissions_ok(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    return not bool(stat.S_IMODE(directory.stat().st_mode) & 0o077)


def os_umask() -> int:
    current = os.umask(0o077)
    os.umask(current)
    return current
