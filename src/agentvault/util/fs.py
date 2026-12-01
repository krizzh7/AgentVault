"""Failure-safe filesystem primitives.

AgentVault's security posture depends on never following attacker-controlled
paths outside the project root and never leaving a half-written state file.
"""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from pathlib import Path

from ..errors import IntegrityError, UsageError, ValidationError

DEFAULT_MAX_BYTES = 64 * 1024 * 1024


def _umask_mode(mode: int) -> int:
    return mode & 0o777


def atomic_write_bytes(path: str | Path, data: bytes, *, mode: int = 0o644) -> Path:
    """Write ``data`` atomically using a temp file in the same directory.

    The file is fsynced before rename and the directory is fsynced afterwards,
    so a crash cannot expose a truncated state file on Linux.
    """

    target = Path(path)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, _umask_mode(mode))
        os.replace(tmp, target)
        try:
            dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            return target
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return target
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def atomic_write_text(path: str | Path, text: str, *, mode: int = 0o644) -> Path:
    return atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def read_bytes_limited(path: str | Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    target = Path(path)
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise UsageError(f"cannot stat {target}: {exc.strerror or exc}") from exc
    if size > max_bytes:
        raise ValidationError(
            f"file {target} is {size} bytes, above the {max_bytes} byte limit"
        )
    try:
        return target.read_bytes()
    except OSError as exc:
        raise UsageError(f"cannot read {target}: {exc.strerror or exc}") from exc


def sha256_file(path: str | Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Return the hex SHA-256 of a regular file without loading it all at once."""

    target = Path(path)
    try:
        st = target.stat()
    except OSError as exc:
        raise UsageError(f"cannot stat {target}: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValidationError(f"not a regular file: {target}")
    if st.st_size > max_bytes:
        raise ValidationError(
            f"file {target} is {st.st_size} bytes, above the {max_bytes} byte limit"
        )
    import hashlib

    h = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_private_dir(path: str | Path) -> Path:
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    os.chmod(target, 0o700)
    return target


def ensure_private_file(path: str | Path) -> Path:
    target = Path(path)
    os.chmod(target, 0o600)
    return target


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def safe_project_path(
    root: str | Path,
    relative: str,
    *,
    must_exist: bool = False,
    allow_symlinks: bool = False,
) -> Path:
    """Resolve a project-relative path and refuse any escape from ``root``.

    Rejects absolute paths, NUL bytes, ``..`` traversal, and (by default)
    symlinks that resolve outside the root. This is the single chokepoint used
    by state file tracking and file evidence.
    """

    root_path = Path(root).resolve()
    if not isinstance(relative, str) or not relative:
        raise ValidationError("path must be a non-empty string")
    if "\x00" in relative:
        raise ValidationError("path contains a NUL byte")
    candidate = Path(relative)
    if candidate.is_absolute():
        raise ValidationError(f"absolute paths are not allowed: {relative!r}")
    if any(part == ".." for part in candidate.parts):
        raise ValidationError(f"path traversal is not allowed: {relative!r}")

    joined = root_path / candidate
    if joined.is_symlink() and not allow_symlinks:
        raise ValidationError(f"symlinks are not allowed for tracked paths: {relative!r}")
    resolved = joined.resolve()
    try:
        resolved.relative_to(root_path)
    except ValueError as exc:
        raise ValidationError(
            f"path escapes the project root: {relative!r}"
        ) from exc
    if must_exist and not resolved.exists():
        raise ValidationError(f"path does not exist: {relative!r}")
    return resolved


def normalise_relative(path: str) -> str:
    """Normalise a user-supplied relative path to POSIX form."""

    if not isinstance(path, str) or not path.strip():
        raise ValidationError("path must be a non-empty string")
    if "\x00" in path:
        raise ValidationError("path contains a NUL byte")
    p = Path(path.strip())
    if p.is_absolute():
        raise ValidationError(f"absolute paths are not allowed: {path!r}")
    parts = [part for part in p.parts if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValidationError(f"path traversal is not allowed: {path!r}")
    if not parts:
        raise ValidationError("path must not be empty")
    return "/".join(parts)


def remove_file_quietly(path: str | Path) -> None:
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            raise


def check_not_world_writable(path: str | Path) -> bool:
    st = Path(path).stat()
    return not bool(st.st_mode & stat.S_IWOTH)


def describe_mode(path: str | Path) -> str:
    return oct(stat.S_IMODE(Path(path).stat().st_mode))


def require_regular_file(path: str | Path) -> Path:
    target = Path(path)
    if target.is_symlink():
        raise IntegrityError(f"refusing to operate on a symlink: {target}")
    if not target.is_file():
        raise UsageError(f"not a regular file: {target}")
    return target
