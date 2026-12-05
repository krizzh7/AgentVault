"""Sandbox policy: profiles, strict validation, and plan construction.

The plan is the single artefact the launcher executes. It contains only
allow-listed mounts, Landlock rules, a seccomp deny-list, resource limits and
network destinations. It never contains credentials.

Design rules
------------
* Paths are allow-lists, never broad bind mounts of ``/``.
* Every sensitive project path is hidden by an overlay after the workspace is
  mounted, even when the workspace itself is read-only.
* A path that cannot be resolved safely aborts plan creation (fail closed).
* Network allow-list entries are resolved to addresses by the trusted
  controller; the sandbox itself gets no DNS resolution.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import shutil
import socket
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from ..config import Config
from ..errors import ValidationError
from ..util.canonical import digest
from ..util.fs import is_within
from ..util.ids import new_id
from ..util.time import now_iso

PLAN_SCHEMA = "agentvault.sandbox.plan/1"
IDENTITY_PLACEHOLDER = "agentvault-agent"

PROFILES: dict[str, dict[str, Any]] = {
    "strict": {
        "description": "Offline, dedicated identity, Landlock + seccomp + cgroup + namespaces.",
        "network": "offline",
        "require_cgroup": True,
        "require_dedicated_identity": True,
        "include_project_readonly": True,
    },
    "workspace": {
        "description": "Strict isolation with the project mounted read-only at /workspace.",
        "network": "offline",
        "require_cgroup": True,
        "require_dedicated_identity": True,
        "include_project_readonly": True,
    },
    "networked": {
        "description": "Strict isolation plus an explicit nftables egress allow-list.",
        "network": "allowlist",
        "require_cgroup": True,
        "require_dedicated_identity": True,
        "include_project_readonly": True,
    },
    "dev": {
        "description": (
            "Isolation for an unprivileged developer: Landlock + seccomp + namespaces, "
            "current identity allowed, cgroup limits optional."
        ),
        "network": "offline",
        "require_cgroup": False,
        "require_dedicated_identity": False,
        "include_project_readonly": True,
    },
}

NETWORK_MODES = {"offline", "allowlist", "unrestricted"}
SAFE_EXEC_ROOTS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt/agentvault")
AUTO_DENY_NAMES = (
    "state.lock.json",
    "agentvault.toml",
    "sandbox.toml",
    ".env",
    ".env.local",
    ".git",
    ".ssh",
    ".aws",
    ".gnupg",
    ".venv",
    "venv",
    "secrets.salt",
    "agentvault.db",
)
AUTO_DENY_GLOBS = ("*.pem", "*.key", "id_rsa*", "id_ed25519*", ".env.*", "*.p12", "*.pfx")


def _digest(value: Any) -> str:
    return digest(value)


def _as_list(value: Any, name: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be an array")
    return value


def _as_int(value: Any, name: str, *, minimum: int, maximum: int, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{name} must be between {minimum} and {maximum}")
    return value


def _known_keys(section: str, data: dict[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValidationError(
            f"sandbox policy [{section}] has unknown keys: {', '.join(unknown)}",
            hint="Unknown keys are rejected so a typo cannot weaken the sandbox.",
        )


@dataclass
class NetworkRule:
    host: str
    port: int
    protocol: str = "tcp"
    allow_private: bool = False
    allow_metadata: bool = False
    addresses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "allow_private": self.allow_private,
            "allow_metadata": self.allow_metadata,
            "addresses": list(self.addresses),
        }


@dataclass
class SandboxPolicy:
    profile: str
    network: str
    include_project_readonly: bool
    read: list[str]
    write: list[str]
    execute: list[str]
    deny: list[str]
    allowlist: list[NetworkRule]
    allow_private_network: bool
    allow_metadata: bool
    allow_unrestricted_network: bool
    cpu_seconds: int
    cpu_percent: int
    memory_mb: int
    pids: int
    timeout_seconds: int
    file_size_mb: int
    open_files: int
    seccomp_extra_deny: list[str]
    seccomp_kill: bool
    identity: str
    require_dedicated_identity: bool
    require_cgroup: bool
    require_landlock: bool
    require_seccomp: bool
    require_namespaces: bool
    warnings: list[str] = field(default_factory=list)
    storage_mb: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "network": self.network,
            "include_project_readonly": self.include_project_readonly,
            "read": list(self.read),
            "write": list(self.write),
            "execute": list(self.execute),
            "deny": list(self.deny),
            "allowlist": [item.to_dict() for item in self.allowlist],
            "allow_private_network": self.allow_private_network,
            "allow_metadata": self.allow_metadata,
            "allow_unrestricted_network": self.allow_unrestricted_network,
            "resources": {
                "cpu_seconds": self.cpu_seconds,
                "cpu_percent": self.cpu_percent,
                "memory_mb": self.memory_mb,
                "pids": self.pids,
                "timeout_seconds": self.timeout_seconds,
                "file_size_mb": self.file_size_mb,
                "open_files": self.open_files,
                "storage_mb": self.storage_mb,
            },
            "seccomp": {
                "mode": "deny-list",
                "extra_deny": list(self.seccomp_extra_deny),
                "kill": self.seccomp_kill,
            },
            "identity": self.identity,
            "require_dedicated_identity": self.require_dedicated_identity,
            "require_cgroup": self.require_cgroup,
            "require_landlock": self.require_landlock,
            "require_seccomp": self.require_seccomp,
            "require_namespaces": self.require_namespaces,
        }

    def policy_digest(self) -> str:
        return _digest(self.to_dict())


def _default_policy(config: Config, profile: str) -> SandboxPolicy:
    if profile not in PROFILES:
        raise ValidationError(
            f"unknown sandbox profile {profile!r}",
            hint="Choose one of: " + ", ".join(sorted(PROFILES)),
        )
    preset = PROFILES[profile]
    return SandboxPolicy(
        profile=profile,
        network=preset["network"],
        include_project_readonly=bool(preset["include_project_readonly"]),
        read=[],
        write=[],
        execute=[],
        deny=[],
        allowlist=[],
        allow_private_network=False,
        allow_metadata=False,
        allow_unrestricted_network=False,
        cpu_seconds=30,
        cpu_percent=100,
        memory_mb=512,
        pids=128,
        timeout_seconds=60,
        file_size_mb=64,
        open_files=256,
        seccomp_extra_deny=[],
        seccomp_kill=False,
        identity=config.sandbox.identity or IDENTITY_PLACEHOLDER,
        require_dedicated_identity=bool(preset["require_dedicated_identity"]),
        require_cgroup=bool(preset["require_cgroup"]),
        require_landlock=config.sandbox.require_landlock,
        require_seccomp=config.sandbox.require_seccomp,
        require_namespaces=config.sandbox.require_namespaces,
    )


def _parse_network_rule(item: Any, index: int, policy: SandboxPolicy) -> NetworkRule:
    if isinstance(item, str):
        host, _, port_text = item.rpartition(":")
        if not host or not port_text.isdigit():
            raise ValidationError(
                f"network_allow[{index}] must be 'host:port' or a table",
                details={"value": item},
            )
        return NetworkRule(host=host, port=int(port_text))
    if not isinstance(item, dict):
        raise ValidationError(f"network_allow[{index}] must be a string or table")
    _known_keys(
        f"network_allow[{index}]",
        item,
        {"host", "port", "protocol", "allow_private", "allow_metadata"},
    )
    host = item.get("host")
    if not isinstance(host, str) or not host.strip():
        raise ValidationError(f"network_allow[{index}].host must be a non-empty string")
    port = item.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValidationError(f"network_allow[{index}].port must be 1-65535")
    protocol = item.get("protocol", "tcp")
    if protocol not in {"tcp", "udp"}:
        raise ValidationError(f"network_allow[{index}].protocol must be tcp or udp")
    return NetworkRule(
        host=host.strip(),
        port=port,
        protocol=protocol,
        allow_private=bool(item.get("allow_private", False)),
        allow_metadata=bool(item.get("allow_metadata", False)),
    )


def load_policy(
    config: Config,
    *,
    profile: str | None = None,
    policy_file: str | None = None,
) -> SandboxPolicy:
    """Load ``sandbox.toml`` (if present) merged over a named profile."""

    path = Path(policy_file).expanduser() if policy_file else config.root / config.sandbox.policy_path
    selected = profile or config.sandbox.default_profile
    data: dict[str, Any] = {}
    if path:
        if not path.is_absolute():
            path = (config.root / path).resolve()
        if path.exists():
            if not path.is_file():
                raise ValidationError(f"sandbox policy path is not a file: {path}")
            try:
                data = tomllib.loads(path.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ValidationError(f"cannot parse sandbox policy {path}: {exc}") from exc
        elif policy_file:
            raise ValidationError(f"sandbox policy file not found: {path}")

    _known_keys(
        "root",
        data,
        {"profile", "network", "filesystem", "resources", "seccomp", "identity"},
    )
    profile_section = data.get("profile", {})
    if not isinstance(profile_section, dict):
        raise ValidationError("sandbox policy [profile] must be a table")
    _known_keys("profile", profile_section, {"name"})
    if profile_section.get("name"):
        selected = str(profile_section["name"])
    policy = _default_policy(config, selected)

    net_section = data.get("network", {})
    if not isinstance(net_section, dict):
        raise ValidationError("sandbox policy [network] must be a table")
    _known_keys(
        "network",
        net_section,
        {
            "mode",
            "allow",
            "allow_private",
            "allow_metadata",
            "allow_unrestricted",
        },
    )
    if net_section.get("mode"):
        mode = str(net_section["mode"])
        if mode not in NETWORK_MODES:
            raise ValidationError(
                f"[network] mode must be one of {sorted(NETWORK_MODES)}"
            )
        policy.network = mode
    policy.allow_private_network = bool(net_section.get("allow_private", False))
    policy.allow_metadata = bool(net_section.get("allow_metadata", False))
    policy.allow_unrestricted_network = bool(net_section.get("allow_unrestricted", False))
    for index, item in enumerate(_as_list(net_section.get("allow"), "network.allow")):
        policy.allowlist.append(_parse_network_rule(item, index, policy))

    fs_section = data.get("filesystem", {})
    if not isinstance(fs_section, dict):
        raise ValidationError("sandbox policy [filesystem] must be a table")
    _known_keys(
        "filesystem",
        fs_section,
        {"read", "write", "execute", "deny", "include_project_readonly"},
    )
    policy.read = [str(item) for item in _as_list(fs_section.get("read"), "filesystem.read")]
    policy.write = [str(item) for item in _as_list(fs_section.get("write"), "filesystem.write")]
    policy.execute = [
        str(item) for item in _as_list(fs_section.get("execute"), "filesystem.execute")
    ]
    policy.deny = [str(item) for item in _as_list(fs_section.get("deny"), "filesystem.deny")]
    if "include_project_readonly" in fs_section:
        policy.include_project_readonly = bool(fs_section["include_project_readonly"])

    resources = data.get("resources", {})
    if not isinstance(resources, dict):
        raise ValidationError("sandbox policy [resources] must be a table")
    _known_keys(
        "resources",
        resources,
        {
            "cpu_seconds",
            "cpu_percent",
            "memory_mb",
            "pids",
            "timeout_seconds",
            "file_size_mb",
            "open_files",
            "storage_mb",
        },
    )
    policy.cpu_seconds = _as_int(
        resources.get("cpu_seconds"), "resources.cpu_seconds", minimum=1, maximum=86400, default=30
    )
    policy.cpu_percent = _as_int(
        resources.get("cpu_percent"), "resources.cpu_percent", minimum=1, maximum=100, default=100
    )
    policy.memory_mb = _as_int(
        resources.get("memory_mb"), "resources.memory_mb", minimum=16, maximum=1_048_576, default=512
    )
    policy.pids = _as_int(resources.get("pids"), "resources.pids", minimum=1, maximum=32768, default=128)
    policy.timeout_seconds = _as_int(
        resources.get("timeout_seconds"),
        "resources.timeout_seconds",
        minimum=1,
        maximum=86400,
        default=60,
    )
    policy.file_size_mb = _as_int(
        resources.get("file_size_mb"),
        "resources.file_size_mb",
        minimum=1,
        maximum=1_048_576,
        default=64,
    )
    policy.open_files = _as_int(
        resources.get("open_files"), "resources.open_files", minimum=16, maximum=1_048_576, default=256
    )
    storage = resources.get("storage_mb")
    policy.storage_mb = (
        _as_int(storage, "resources.storage_mb", minimum=1, maximum=1_048_576, default=256)
        if storage is not None
        else None
    )

    sec_section = data.get("seccomp", {})
    if not isinstance(sec_section, dict):
        raise ValidationError("sandbox policy [seccomp] must be a table")
    _known_keys("seccomp", sec_section, {"mode", "extra_deny", "kill_on_violation"})
    if sec_section.get("mode") not in (None, "deny-list"):
        raise ValidationError(
            "[seccomp] mode must be 'deny-list' (allow-list filters are not implemented)"
        )
    policy.seccomp_extra_deny = [
        str(item) for item in _as_list(sec_section.get("extra_deny"), "seccomp.extra_deny")
    ]
    policy.seccomp_kill = bool(sec_section.get("kill_on_violation", False))

    ident_section = data.get("identity", {})
    if not isinstance(ident_section, dict):
        raise ValidationError("sandbox policy [identity] must be a table")
    _known_keys("identity", ident_section, {"name", "require_dedicated"})
    if ident_section.get("name"):
        policy.identity = str(ident_section["name"])
    if "require_dedicated" in ident_section:
        policy.require_dedicated_identity = bool(ident_section["require_dedicated"])

    if policy.network == "allowlist" and not policy.allowlist:
        policy.warnings.append(
            "network mode is allowlist with no destinations: all egress will be blocked"
        )
    if policy.network == "unrestricted" and not policy.allow_unrestricted_network:
        raise ValidationError(
            "network mode 'unrestricted' requires allow_unrestricted = true in the policy",
            hint="Unrestricted network access must be an explicit, reviewed decision.",
        )
    return policy


# -- path resolution -------------------------------------------------------


def _clean_relative(value: str, *, field_name: str) -> str:
    if not value or "\x00" in value:
        raise ValidationError(f"{field_name} contains an empty or NUL path")
    path = Path(value)
    if path.is_absolute():
        raise ValidationError(f"{field_name} must be relative to the project: {value!r}")
    if any(part == ".." for part in path.parts):
        raise ValidationError(f"{field_name} must not contain '..': {value!r}")
    normalised = path.as_posix().lstrip("./")
    if not normalised:
        raise ValidationError(f"{field_name} must not be the project root")
    return normalised


def _resolve_project_path(config: Config, value: str, *, field_name: str, must_exist: bool) -> Path:
    if Path(value).is_absolute():
        raise ValidationError(f"{field_name} must be relative to the project: {value!r}")
    normalised = _clean_relative(value, field_name=field_name)
    target = (config.root / normalised).resolve()
    if not is_within(target, config.root):
        raise ValidationError(
            f"{field_name} escapes the project through a symlink: {value!r}",
            details={"resolved": str(target)},
        )
    if must_exist and not target.exists():
        raise ValidationError(f"{field_name} does not exist: {value!r}")
    return target


def _check_bind_source(path: Path, *, field_name: str, allow_dir: bool = True) -> None:
    if not path.exists():
        raise ValidationError(f"{field_name} does not exist: {path}")
    if path.is_symlink():
        resolved = path.resolve()
        if resolved != path:
            raise ValidationError(
                f"{field_name} is a symlink; bind sources must be real paths: {path}",
                hint="Point the policy at the resolved path instead.",
            )
    if path.is_dir() and not allow_dir:
        raise ValidationError(f"{field_name} must be a file: {path}")
    if not (path.is_file() or path.is_dir()):
        raise ValidationError(f"{field_name} is not a regular file or directory: {path}")
    if path == Path("/"):
        raise ValidationError(f"{field_name} must not be the filesystem root")


def resolve_identity(name: str) -> dict[str, Any]:
    """Resolve a dedicated identity without ever silently using root."""

    import pwd

    requested = str(name or "").strip()
    if not requested:
        raise ValidationError("sandbox identity must not be empty")
    if requested == "self":
        uid = os.getuid()
        try:
            entry = pwd.getpwuid(uid)
            username, gid = entry.pw_name, entry.pw_gid
        except KeyError:
            username, gid = str(uid), os.getgid()
        return {
            "name": username,
            "uid": uid,
            "gid": gid,
            "dedicated": uid != 0 and uid >= 1000,
            "source": "self",
        }
    if requested.isdigit():
        uid = int(requested)
        if uid == 0:
            raise ValidationError("sandbox identity must not be uid 0")
        try:
            entry = pwd.getpwuid(uid)
            username, gid = entry.pw_name, entry.pw_gid
        except KeyError:
            username, gid = str(uid), uid
        return {
            "name": username,
            "uid": uid,
            "gid": gid,
            "dedicated": uid != 0,
            "source": "numeric",
        }
    try:
        entry = pwd.getpwnam(requested)
    except KeyError as exc:
        raise ValidationError(
            f"sandbox identity {requested!r} does not exist",
            hint=(
                "Run 'agentvault sandbox identity ensure' as root, or set "
                "[sandbox] identity to an existing unprivileged account."
            ),
        ) from exc
    if entry.pw_uid == 0:
        raise ValidationError("sandbox identity must not be root")
    return {
        "name": entry.pw_name,
        "uid": entry.pw_uid,
        "gid": entry.pw_gid,
        "dedicated": entry.pw_uid >= 1000,
        "source": "passwd",
    }


def _project_deny_paths(config: Config, policy: SandboxPolicy) -> list[Path]:
    candidates: list[Path] = [
        config.state_path,
        config.config_path,
        config.runtime_dir,
        config.root / config.sandbox.policy_path,
    ]
    try:
        key_dir = config.resolve_key_dir()
        if is_within(key_dir, config.root):
            candidates.append(key_dir)
    except Exception:
        # If key-directory validation fails, deny the conventional locations.
        candidates.append(config.root / ".agentvault" / "keys")
    for name in AUTO_DENY_NAMES:
        candidates.append(config.root / name)
    for pattern in AUTO_DENY_GLOBS:
        try:
            candidates.extend(config.root.glob(pattern))
        except OSError:
            continue
    for value in policy.deny:
        raw = Path(value)
        target = raw if raw.is_absolute() else config.root / raw
        candidates.append(target.resolve() if target.exists() else target)

    # The controller's own package (editable installs often live in the repo).
    try:
        import agentvault

        package_dir = Path(agentvault.__file__).resolve().parent
        candidates.append(package_dir)
    except Exception:
        pass

    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        if is_within(resolved, config.root) and resolved != config.root:
            unique.append(resolved)
    return unique


# -- plan ------------------------------------------------------------------


def _which_executable(command: list[str]) -> Path:
    if not command or any(not isinstance(arg, str) for arg in command):
        raise ValidationError("sandbox command must be a non-empty list of strings")
    if any("\x00" in arg for arg in command):
        raise ValidationError("sandbox command contains a NUL byte")
    if len(command) > 64:
        raise ValidationError("sandbox command has too many arguments (max 64)")
    if sum(len(arg.encode('utf-8')) for arg in command) > 64 * 1024:
        raise ValidationError("sandbox command is larger than 64 KiB")
    first = command[0]
    if not first:
        raise ValidationError("sandbox executable must not be empty")
    candidate = Path(first)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        found = shutil.which(first)
        if not found:
            raise ValidationError(f"sandbox executable not found: {first!r}")
        resolved = Path(found).resolve()
    if not resolved.is_file():
        raise ValidationError(f"sandbox executable is not a regular file: {resolved}")
    if not os.access(resolved, os.X_OK):
        raise ValidationError(f"sandbox executable is not executable: {resolved}")
    return resolved


def _under_any(path: Path, roots: tuple[str, ...] | list[str]) -> bool:
    for root in roots:
        try:
            if is_within(path, Path(root).resolve()):
                return True
        except OSError:
            continue
    return False


def _resolve_network(policy: SandboxPolicy) -> list[dict[str, Any]]:
    resolved: list[dict[str, Any]] = []
    metadata = ipaddress.ip_address("169.254.169.254")
    for rule in policy.allowlist:
        try:
            address_texts = {info[4][0] for info in socket.getaddrinfo(rule.host, rule.port)}
        except OSError as exc:
            raise ValidationError(
                f"cannot resolve network_allow host {rule.host!r}: {exc}",
                hint="Allow-list entries are resolved by the controller; DNS is not available inside the sandbox.",
            ) from exc
        addresses: list[str] = []
        for text in sorted(address_texts):
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            if address.version != 4:
                continue  # the veth allow-list path is IPv4-only
            is_metadata = address == metadata
            if is_metadata and not (rule.allow_metadata or policy.allow_metadata):
                raise ValidationError(
                    f"refusing cloud metadata endpoint in network allow-list: {address}"
                )
            private = (
                address.is_private
                or address.is_loopback
                or address.is_link_local
                or address.is_multicast
                or address.is_reserved
                or address.is_unspecified
            )
            if private and not (rule.allow_private or policy.allow_private_network):
                raise ValidationError(
                    f"refusing private/loopback destination {address} without explicit allow_private",
                    hint="Local services and private networks are denied by default.",
                )
            addresses.append(str(address))
        if not addresses:
            raise ValidationError(
                f"network_allow host {rule.host!r} has no IPv4 addresses; the sandbox egress path is IPv4-only"
            )
        rule.addresses = addresses
        resolved.append(rule.to_dict())
    return resolved


def build_plan(
    config: Config,
    policy: SandboxPolicy,
    command: list[str],
    *,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Build an executable sandbox plan. Raises on anything unsafe."""

    executable = _which_executable(command)
    execute_roots = list(SAFE_EXEC_ROOTS)
    for index, value in enumerate(policy.execute):
        target = _resolve_project_path(config, value, field_name=f"filesystem.execute[{index}]", must_exist=True)
        execute_roots.append(str(target if target.is_dir() else target.parent))
    if not _under_any(executable, execute_roots):
        raise ValidationError(
            f"executable {executable} is outside the allow-listed system paths",
            hint="Add its directory to [filesystem] execute, or invoke a system interpreter.",
        )

    run_id = run_id or new_id("sbx")
    project = config.root
    # Controller artefacts live outside the project so the agent identity does
    # not need traverse permission on .agentvault (which holds the database and
    # signing keys). /run is used when running as root; otherwise a private
    # per-uid runtime directory is used.
    if os.geteuid() == 0 and Path("/run").is_dir() and os.access("/run", os.W_OK):
        runtime = Path("/run/agentvault") / config.project_id
    else:
        base = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/agentvault-{os.getuid()}")
        runtime = base / "agentvault" / config.project_id
    os.makedirs(runtime, mode=0o755, exist_ok=True)
    try:
        os.chmod(runtime, 0o755)
    except OSError:
        pass
    run_dir = runtime / "runs" / run_id
    work_dir = run_dir / "work"
    tmp_dir = run_dir / "tmp"
    shm_dir = run_dir / "shm"
    status_dir = run_dir / "status"
    lib_dir = run_dir / "lib"

    mounts: list[dict[str, Any]] = []
    warnings = list(policy.warnings)

    def mount(op: str, source: str | None, dest: str) -> None:
        item: dict[str, Any] = {"op": op, "dest": dest}
        if source is not None:
            item["source"] = source
        mounts.append(item)

    # Base system. /usr is mounted read-only; merged-/usr symlinks keep the
    # conventional paths working without exposing the host root.
    mount("ro-bind", "/usr", "/usr")
    for link, target in (
        ("/bin", "usr/bin"),
        ("/sbin", "usr/sbin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib64"),
    ):
        if Path(link).is_symlink():
            mount("symlink", target, link)
        elif Path(link).is_dir():
            mount("ro-bind", link, link)
    mount("proc", None, "/proc")
    mount("dev", None, "/dev")
    mount("tmpfs", None, "/run")
    mount("symlink", "/run", "/var/run")
    mount("bind", str(tmp_dir), "/tmp")
    mount("bind", str(tmp_dir), "/var/tmp")
    mount("bind", str(shm_dir), "/dev/shm")

    # Minimal /etc. Never bind the whole host /etc: it contains machine
    # credentials and service configuration. The directory itself must be
    # traversable by the dropped identity so the individual file binds can be
    # read; bwrap otherwise creates an implicit 0700 parent.
    mount("dir", None, "/etc")
    etc_files = [
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/hosts",
        "/etc/gai.conf",
    ]
    if policy.network in {"allowlist", "unrestricted"}:
        etc_files.append("/etc/resolv.conf")
    for path in etc_files:
        if Path(path).is_file():
            mount("ro-bind", path, path)
    for path in ("/etc/ssl", "/etc/ca-certificates", "/etc/alternatives"):
        if Path(path).exists():
            mount("ro-bind", path, path)

    # The only writable scratch directory the agent owns.
    mount("dir", None, "/work")
    mount("bind", str(work_dir), "/work")
    mount("dir", None, "/mnt")

    read_paths: list[str] = []
    if policy.include_project_readonly:
        mount("dir", None, "/workspace")
        mount("ro-bind", str(project), "/workspace")
        read_paths.append("/workspace")
    elif policy.read:
        mount("dir", None, "/workspace")

    for index, value in enumerate(policy.read):
        target = _resolve_project_path(config, value, field_name=f"filesystem.read[{index}]", must_exist=True)
        _check_bind_source(target, field_name=f"filesystem.read[{index}]")
        if policy.include_project_readonly and is_within(target, project):
            continue  # already visible through the read-only workspace
        dest = f"/mnt/read/{index}"
        mount("dir", None, "/mnt/read")
        mount("ro-bind", str(target), dest)
        read_paths.append(dest)

    write_paths: list[str] = []
    for index, value in enumerate(policy.write):
        target = _resolve_project_path(config, value, field_name=f"filesystem.write[{index}]", must_exist=True)
        _check_bind_source(target, field_name=f"filesystem.write[{index}]")
        if is_within(target, project):
            dest = "/workspace/" + target.relative_to(project).as_posix()
            if not policy.include_project_readonly:
                mount("dir", None, "/workspace")
            mount("bind", str(target), dest)
        else:  # pragma: no cover - _resolve_project_path rejects this
            dest = f"/mnt/write/{index}"
            mount("dir", None, "/mnt/write")
            mount("bind", str(target), dest)
        write_paths.append(dest)
        read_paths.append(dest)

    # Hidden paths are mounted over after the workspace/write binds.
    protected: list[str] = []
    empty_file = str(run_dir / "empty")
    for hidden in _project_deny_paths(config, policy):
        if not is_within(hidden, project):
            continue
        relative = hidden.relative_to(project).as_posix()
        destination = "/workspace/" + relative
        if hidden.is_dir():
            mount("tmpfs", None, destination)
        elif hidden.exists():
            mount("ro-bind", empty_file, destination)
        else:
            continue
        protected.append(destination)

    # Controller artefacts, read-only except the status directory.
    mount("dir", None, "/run/agentvault")
    mount("ro-bind", str(run_dir / "plan.json"), "/run/agentvault/plan.json")
    mount("ro-bind", str(lib_dir / "jail.py"), "/run/agentvault/jail.py")
    mount("ro-bind", str(lib_dir / "landlock.py"), "/run/agentvault/landlock.py")
    mount("ro-bind", str(lib_dir / "seccomp.py"), "/run/agentvault/seccomp.py")
    mount("ro-bind", str(run_dir / "identity-check"), "/run/agentvault/identity-check")
    mount("ro-bind", str(run_dir / "root-check"), "/run/agentvault/root-check")
    mount("dir", None, "/run/agentvault/status")
    mount("bind", str(status_dir), "/run/agentvault/status")

    # Landlock allow-list, expressed with paths as they exist *inside* the
    # mount namespace.
    landlock: list[dict[str, str]] = []
    for path in ("/usr", "/bin", "/sbin", "/lib", "/lib64"):
        landlock.append({"path": path, "access": "execute"})
    for path in (
        "/proc",
        "/dev",
        "/dev/random",
        "/dev/urandom",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/alternatives",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
    ):
        landlock.append({"path": path, "access": "read"})
    for path in ("/dev/null", "/dev/zero", "/dev/full"):
        landlock.append({"path": path, "access": "write"})
    for path in etc_files:
        landlock.append({"path": path, "access": "read"})
    for path in ("/work", "/tmp", "/var/tmp", "/dev/shm", "/run/agentvault/status"):
        landlock.append({"path": path, "access": "write"})
    landlock.append({"path": "/run/agentvault", "access": "read"})
    for path in read_paths:
        landlock.append({"path": path, "access": "read"})
    for path in write_paths:
        landlock.append({"path": path, "access": "write"})
    for root in execute_roots:
        landlock.append({"path": root, "access": "execute"})

    # De-duplicate Landlock rules, preferring the strongest access.
    rank = {"read": 1, "execute": 2, "read_write": 3, "write": 3}
    merged: dict[str, dict[str, str]] = {}
    for rule in landlock:
        current = merged.get(rule["path"])
        if current is None or rank[rule["access"]] > rank[current["access"]]:
            merged[rule["path"]] = rule
    landlock = sorted(merged.values(), key=lambda item: (item["path"], item["access"]))

    seccomp_extra = policy.seccomp_extra_deny
    from .seccomp import DEFAULT_DENY

    deny = list(DEFAULT_DENY)
    for name in seccomp_extra:
        if name not in deny:
            deny.append(name)

    network = {
        "mode": policy.network,
        "allow": _resolve_network(policy) if policy.network == "allowlist" else [],
        "host_netns": os.readlink("/proc/self/ns/net"),
    }

    resources = {
        "cpu_seconds": policy.cpu_seconds,
        "cpu_percent": policy.cpu_percent,
        "memory_mb": policy.memory_mb,
        "pids": policy.pids,
        "timeout_seconds": policy.timeout_seconds,
        "file_size_mb": policy.file_size_mb,
        "open_files": policy.open_files,
        "storage_mb": policy.storage_mb,
    }

    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "agentvault_version": __version__,
        "run_id": run_id,
        "created_at": now_iso(),
        "profile": policy.profile,
        "policy": policy.to_dict(),
        "policy_digest": policy.policy_digest(),
        "target": {
            "argv": list(command),
            "executable": str(executable),
            "digest": _digest({"argv": command, "executable": str(executable)}),
        },
        "cwd": "/work",
        "identity_mode": "setpriv" if os.geteuid() == 0 else "userns-self",
        "environment": {
            "PATH": "/usr/bin:/bin",
            "HOME": "/work",
            "TMPDIR": "/tmp",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TERM": "dumb",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        "mounts": mounts,
        "landlock": landlock,
        "seccomp": {
            "mode": "deny-list",
            "deny": deny,
            "kill": policy.seccomp_kill,
        },
        "resources": resources,
        "network": network,
        "protected_paths": protected,
        "warnings": warnings,
        "limits": {
            "network": "IPv4 egress allow-list via nftables" if policy.network == "allowlist" else policy.network,
            "disk": "RLIMIT_FSIZE only; per-directory disk quotas are not available through this backend",
            "cgroup": "memory, pids, cpu.max" if policy.require_cgroup else "optional",
        },
        "critical_paths": {
            "runtime": str(run_dir),
            "work": str(work_dir),
            "tmp": str(tmp_dir),
            "shm": str(shm_dir),
            "status": str(status_dir),
            "lib": str(lib_dir),
            "plan": str(run_dir / "plan.json"),
            "empty": empty_file,
        },
    }
    plan["plan_digest"] = _digest({k: v for k, v in plan.items() if k != "plan_digest"})
    # Keep the last mount for a destination (later overlays win), but do not
    # repeat identical directory creations.
    seen_dirs: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for item in mounts:
        if item["op"] == "dir":
            if item["dest"] in seen_dirs:
                continue
            seen_dirs.add(item["dest"])
        deduped.append(item)
    plan["mounts"] = deduped
    return plan


def ensure_runtime_dirs(plan: dict[str, Any], identity: dict[str, Any]) -> None:
    """Create runtime artefacts with ownership appropriate for the sandbox."""

    paths = plan["critical_paths"]
    run_dir = Path(paths["runtime"])
    for directory in (run_dir, Path(paths["lib"])):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o755)
    for directory in (Path(paths["work"]), Path(paths["tmp"]), Path(paths["shm"]), Path(paths["status"])):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
    empty = Path(paths["empty"])
    empty.write_bytes(b"")
    os.chmod(empty, 0o644)

    uid = int(identity["uid"])
    gid = int(identity["gid"])
    identity_check = run_dir / "identity-check"
    root_check = run_dir / "root-check"
    identity_check.write_text("identity-ok\n", encoding="utf-8")
    root_check.write_text("root-only\n", encoding="utf-8")
    os.chmod(identity_check, 0o600)
    if os.geteuid() == 0:
        os.chmod(root_check, 0o600)
        os.chown(identity_check, uid, gid)
        os.chown(root_check, 0, 0)
    else:
        # The controller cannot own a file as another uid; mode 0000 makes the
        # marker unreadable for the unprivileged sandbox identity.
        os.chmod(root_check, 0o000)
    if os.geteuid() == 0:
        for directory in (
            Path(paths["work"]),
            Path(paths["tmp"]),
            Path(paths["shm"]),
            Path(paths["status"]),
        ):
            for child in [directory, *directory.iterdir()]:
                try:
                    os.chown(child, uid, gid, follow_symlinks=False)
                except OSError:
                    pass
    for directory in (Path(paths["work"]), Path(paths["tmp"]), Path(paths["shm"])):
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    try:
        os.chmod(Path(paths["status"]), 0o700)
    except OSError:
        pass


def write_plan(plan: dict[str, Any]) -> None:
    import json

    path = Path(plan["critical_paths"]["plan"])
    path.write_text(json.dumps(plan, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(path, 0o644)


def install_jail(plan: dict[str, Any]) -> None:
    """Copy the standalone jail modules next to the plan."""

    lib_dir = Path(plan["critical_paths"]["lib"])
    source_dir = Path(__file__).resolve().parent
    for name in ("jail.py", "landlock.py", "seccomp.py"):
        target = lib_dir / name
        target.write_bytes((source_dir / name).read_bytes())
        os.chmod(target, 0o644)


def policy_summary(policy: SandboxPolicy) -> dict[str, Any]:
    return {
        "profile": policy.profile,
        "description": PROFILES.get(policy.profile, {}).get("description", ""),
        "network": policy.network,
        "allowlist": [item.to_dict() for item in policy.allowlist],
        "read": policy.read,
        "write": policy.write,
        "execute": policy.execute,
        "deny": policy.deny,
        "resources": policy.to_dict()["resources"],
        "identity": policy.identity,
        "require_cgroup": policy.require_cgroup,
        "require_dedicated_identity": policy.require_dedicated_identity,
        "warnings": policy.warnings,
    }


def _unused(value: Any) -> None:  # pragma: no cover
    """Keep imports honest for type checkers in old Python versions."""

    _ = (fnmatch, stat)
