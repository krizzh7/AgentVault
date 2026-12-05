"""Project configuration (``agentvault.toml``) with strict, typed parsing.

Security-relevant defaults are conservative:

* network evidence verification is off;
* protected files require human approval before a state lock;
* unlock, rollback and import require approval;
* agents can never promote their own memory.
"""

from __future__ import annotations

import fnmatch
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __protocol_version__
from .errors import ConfigError
from .util.canonical import is_digest
from .util.env import env_flag, env_value
from .util.fs import is_within
from .util.ids import new_id, validate_id
from .util.time import now_iso

KNOWN_SECTIONS = {
    "project",
    "state",
    "memory",
    "network",
    "approvals",
    "monitoring",
    "secrets",
    "audit",
    "sandbox",
    "capabilities",
}
DEFAULT_PROTECTED = [
    "state.lock.json",
    "agentvault.toml",
    "src/**",
    "config/**",
    "migrations/**",
    "deploy/**",
    ".github/**",
]
SEVERITIES = {"info", "low", "medium", "high", "critical"}
TRUST_LEVELS = {"UNTRUSTED", "PENDING_VERIFICATION", "VERIFIED", "HUMAN_APPROVED", "REJECTED", "REVOKED"}


def _as_bool(section: str, key: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"[{section}] {key} must be true or false")
    return value


def _as_int(
    section: str, key: str, value: Any, *, minimum: int = 0, maximum: int | None = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"[{section}] {key} must be an integer")
    if value < minimum:
        raise ConfigError(f"[{section}] {key} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"[{section}] {key} must be <= {maximum}")
    return value


def _as_float(section: str, key: str, value: Any, *, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"[{section}] {key} must be a number")
    number = float(value)
    if number < minimum:
        raise ConfigError(f"[{section}] {key} must be >= {minimum}")
    return number


def _as_str(section: str, key: str, value: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"[{section}] {key} must be a string")
    if not allow_empty and not value.strip():
        raise ConfigError(f"[{section}] {key} must not be empty")
    return value


def _as_str_list(section: str, key: str, value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ConfigError(f"[{section}] {key} must be an array of strings")
    return tuple(value)


def _check_keys(section: str, data: dict[str, Any], allowed: set[str]) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(
            f"[{section}] has unknown keys: {', '.join(sorted(unknown))}",
            hint="Unknown configuration keys are rejected so typos cannot weaken policy.",
        )


def _validate_glob_patterns(patterns: tuple[str, ...]) -> None:
    for pattern in patterns:
        if pattern.startswith("/") or ".." in Path(pattern).parts or "\x00" in pattern:
            raise ConfigError(f"invalid protected path pattern: {pattern!r}")


@dataclass
class StateConfig:
    protocol_version: str = __protocol_version__
    max_file_bytes: int = 64 * 1024 * 1024
    protected_paths: tuple[str, ...] = tuple(DEFAULT_PROTECTED)
    require_approval_for_protected_changes: bool = True
    require_approval_for_unlock: bool = True
    require_approval_for_rollback: bool = True
    require_approval_for_import: bool = True

    def is_protected(self, relative_path: str) -> bool:
        path = relative_path.replace("\\", "/").lstrip("./")
        for pattern in self.protected_paths:
            if fnmatch.fnmatchcase(path, pattern):
                return True
            if fnmatch.fnmatchcase(path, pattern.rstrip("/") + "/**"):
                return True
        return False


@dataclass
class MemoryConfig:
    max_content_bytes: int = 64 * 1024
    max_evidence_items: int = 16
    require_evidence_for_verification: bool = True
    allow_declared_evidence_for_verification: bool = False
    conflict_blocks_promotion: bool = True
    max_parent_refs: int = 32


@dataclass
class NetworkConfig:
    enabled: bool = False
    timeout_seconds: float = 5.0
    max_redirects: int = 3
    max_bytes: int = 64 * 1024
    allow_hosts: tuple[str, ...] = ()


@dataclass
class ApprovalsConfig:
    default_ttl_minutes: float = 60.0
    high_risk_requires_human: bool = True
    allow_self_approval: bool = False
    sign_approvals: bool = False
    extra_risk: dict[str, str] = field(default_factory=dict)


@dataclass
class MonitoringConfig:
    max_repeated_actions: int = 3
    max_handoff_depth: int = 6
    max_retries: int = 3
    max_duration_seconds: int = 3600
    max_cost_usd: float = 0.5
    max_steps: int = 200
    max_tokens: int = 100_000
    detect_agent_cycles: bool = True
    require_approval_to_resume: bool = True


@dataclass
class SecretsConfig:
    mode: str = "quarantine"  # block | quarantine | redact
    pii_action: str = "redact"  # block | quarantine | redact | allow
    block_outbound: bool = True
    extra_patterns: tuple[dict[str, str], ...] = ()


@dataclass
class AuditConfig:
    require_signatures: bool = False
    sign_events: bool = False
    key_dir: str | None = None


@dataclass
class CapabilitiesConfig:
    """Capability-lease defaults.

    ``require_leases`` is the fail-closed switch for sandbox execution: when
    true, the launcher refuses to start a command unless it is handed a live
    lease covering ``sandbox.run``.
    """

    enabled: bool = True
    require_leases: bool = False
    default_ttl_minutes: float = 60.0
    max_delegation_depth: int = 3
    default_tool_budget: int = 1000
    max_tool_budget: int = 1_000_000


@dataclass
class SandboxConfig:
    """OS-level execution isolation defaults.

    Every ``require_*`` flag is a fail-closed switch. If the selected profile
    needs a control and the kernel or host cannot provide it, the launcher
    refuses to start the agent instead of silently weakening the sandbox.
    """

    enabled: bool = True
    default_profile: str = "strict"
    policy_path: str = "sandbox.toml"
    identity: str = "agentvault-agent"
    require_dedicated_identity: bool = True
    require_landlock: bool = True
    require_seccomp: bool = True
    require_namespaces: bool = True
    require_cgroup: bool = True
    require_network_namespace: bool = True
    allow_unrestricted_network: bool = False
    max_output_bytes: int = 1_048_576
    keep_runs: int = 20


@dataclass
class Config:
    root: Path
    project_id: str
    project_name: str
    project_created_at: str
    state: StateConfig = field(default_factory=StateConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    approvals: ApprovalsConfig = field(default_factory=ApprovalsConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    capabilities: CapabilitiesConfig = field(default_factory=CapabilitiesConfig)

    # -- paths -------------------------------------------------------------
    @property
    def config_path(self) -> Path:
        return self.root / "agentvault.toml"

    @property
    def state_path(self) -> Path:
        return self.root / "state.lock.json"

    @property
    def runtime_dir(self) -> Path:
        return self.root / ".agentvault"

    @property
    def db_path(self) -> Path:
        return self.runtime_dir / "agentvault.db"

    @property
    def flock_path(self) -> Path:
        return self.runtime_dir / "state.flock"

    @property
    def proposals_dir(self) -> Path:
        return self.runtime_dir / "proposals"

    @property
    def exports_dir(self) -> Path:
        return self.runtime_dir / "exports"

    @property
    def salt_path(self) -> Path:
        return self.runtime_dir / "secrets.salt"

    def ensure_dirs(self) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_dir, 0o700)
        self.proposals_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)

    # -- loading -----------------------------------------------------------
    @classmethod
    def load(cls, root: str | Path, *, environ: dict[str, str] | None = None) -> "Config":
        root_path = Path(root).expanduser().resolve()
        path = root_path / "agentvault.toml"
        if not path.is_file():
            raise ConfigError(
                f"no AgentVault project found at {root_path}",
                hint="Run 'agentvault init' in the project directory first.",
            )
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc

        env = dict(os.environ if environ is None else environ)
        unknown_sections = set(data) - KNOWN_SECTIONS
        if unknown_sections:
            raise ConfigError(
                f"unknown configuration section(s): {', '.join(sorted(unknown_sections))}"
            )

        project = data.get("project", {})
        _check_keys("project", project, {"id", "name", "created_at"})
        try:
            project_id = validate_id(str(project.get("id", "")), prefix="prj", field="project.id")
        except Exception as exc:
            raise ConfigError(f"invalid [project] id: {exc}") from exc
        project_name = _as_str("project", "name", project.get("name", root_path.name))
        created_at = _as_str("project", "created_at", project.get("created_at", now_iso()))

        state_data = data.get("state", {})
        _check_keys(
            "state",
            state_data,
            {
                "protocol_version",
                "max_file_bytes",
                "protected_paths",
                "require_approval_for_protected_changes",
                "require_approval_for_unlock",
                "require_approval_for_rollback",
                "require_approval_for_import",
            },
        )
        protocol_version = _as_str(
            "state", "protocol_version", state_data.get("protocol_version", __protocol_version__)
        )
        if not re.fullmatch(r"[0-9]+\.[0-9]+", protocol_version):
            raise ConfigError("[state] protocol_version must look like 1.0")
        patterns = _as_str_list(
            "state", "protected_paths", state_data.get("protected_paths", DEFAULT_PROTECTED)
        )
        _validate_glob_patterns(patterns)
        state = StateConfig(
            protocol_version=protocol_version,
            max_file_bytes=_as_int(
                "state", "max_file_bytes", state_data.get("max_file_bytes", 64 * 1024 * 1024), minimum=1024
            ),
            protected_paths=patterns,
            require_approval_for_protected_changes=_as_bool(
                "state",
                "require_approval_for_protected_changes",
                state_data.get("require_approval_for_protected_changes", True),
            ),
            require_approval_for_unlock=_as_bool(
                "state",
                "require_approval_for_unlock",
                state_data.get("require_approval_for_unlock", True),
            ),
            require_approval_for_rollback=_as_bool(
                "state",
                "require_approval_for_rollback",
                state_data.get("require_approval_for_rollback", True),
            ),
            require_approval_for_import=_as_bool(
                "state",
                "require_approval_for_import",
                state_data.get("require_approval_for_import", True),
            ),
        )

        mem_data = data.get("memory", {})
        _check_keys(
            "memory",
            mem_data,
            {
                "max_content_bytes",
                "max_evidence_items",
                "require_evidence_for_verification",
                "allow_declared_evidence_for_verification",
                "conflict_blocks_promotion",
                "max_parent_refs",
            },
        )
        memory = MemoryConfig(
            max_content_bytes=_as_int(
                "memory", "max_content_bytes", mem_data.get("max_content_bytes", 64 * 1024), minimum=1
            ),
            max_evidence_items=_as_int(
                "memory", "max_evidence_items", mem_data.get("max_evidence_items", 16), minimum=0
            ),
            require_evidence_for_verification=_as_bool(
                "memory",
                "require_evidence_for_verification",
                mem_data.get("require_evidence_for_verification", True),
            ),
            allow_declared_evidence_for_verification=_as_bool(
                "memory",
                "allow_declared_evidence_for_verification",
                mem_data.get("allow_declared_evidence_for_verification", False),
            ),
            conflict_blocks_promotion=_as_bool(
                "memory",
                "conflict_blocks_promotion",
                mem_data.get("conflict_blocks_promotion", True),
            ),
            max_parent_refs=_as_int(
                "memory", "max_parent_refs", mem_data.get("max_parent_refs", 32), minimum=0
            ),
        )

        net_data = data.get("network", {})
        _check_keys(
            "network",
            net_data,
            {"enabled", "timeout_seconds", "max_redirects", "max_bytes", "allow_hosts"},
        )
        allow_hosts = _as_str_list("network", "allow_hosts", net_data.get("allow_hosts", []))
        for host in allow_hosts:
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
                raise ConfigError(f"[network] invalid allow_hosts entry: {host!r}")
        network = NetworkConfig(
            enabled=_as_bool("network", "enabled", net_data.get("enabled", False)),
            timeout_seconds=_as_float(
                "network", "timeout_seconds", net_data.get("timeout_seconds", 5.0), minimum=0.1
            ),
            max_redirects=_as_int(
                "network", "max_redirects", net_data.get("max_redirects", 3), minimum=0
            ),
            max_bytes=_as_int(
                "network", "max_bytes", net_data.get("max_bytes", 64 * 1024), minimum=1024
            ),
            allow_hosts=allow_hosts,
        )
        if env_flag("ALLOW_NETWORK", environ=env):
            network.enabled = True
        if env_flag("DISABLE_NETWORK", environ=env):
            network.enabled = False

        appr_data = data.get("approvals", {})
        _check_keys(
            "approvals",
            appr_data,
            {
                "default_ttl_minutes",
                "high_risk_requires_human",
                "allow_self_approval",
                "sign_approvals",
                "extra_risk",
            },
        )
        extra_risk_raw = appr_data.get("extra_risk", {})
        if not isinstance(extra_risk_raw, dict):
            raise ConfigError("[approvals] extra_risk must be a table of operation = risk")
        extra_risk: dict[str, str] = {}
        for operation, risk in extra_risk_raw.items():
            if not isinstance(operation, str) or not operation:
                raise ConfigError("[approvals] extra_risk keys must be operation names")
            if not isinstance(risk, str) or risk not in {"low", "medium", "high", "critical"}:
                raise ConfigError(f"[approvals] invalid risk for {operation!r}")
            extra_risk[operation] = risk
        approvals = ApprovalsConfig(
            default_ttl_minutes=_as_float(
                "approvals",
                "default_ttl_minutes",
                appr_data.get("default_ttl_minutes", 60.0),
                minimum=1.0,
            ),
            high_risk_requires_human=_as_bool(
                "approvals",
                "high_risk_requires_human",
                appr_data.get("high_risk_requires_human", True),
            ),
            allow_self_approval=_as_bool(
                "approvals",
                "allow_self_approval",
                appr_data.get("allow_self_approval", False),
            ),
            sign_approvals=_as_bool(
                "approvals",
                "sign_approvals",
                appr_data.get("sign_approvals", False),
            ),
            extra_risk=extra_risk,
        )

        mon_data = data.get("monitoring", {})
        _check_keys(
            "monitoring",
            mon_data,
            {
                "max_repeated_actions",
                "max_handoff_depth",
                "max_retries",
                "max_duration_seconds",
                "max_cost_usd",
                "max_steps",
                "max_tokens",
                "detect_agent_cycles",
                "require_approval_to_resume",
            },
        )
        monitoring = MonitoringConfig(
            max_repeated_actions=_as_int(
                "monitoring", "max_repeated_actions", mon_data.get("max_repeated_actions", 3), minimum=1
            ),
            max_handoff_depth=_as_int(
                "monitoring", "max_handoff_depth", mon_data.get("max_handoff_depth", 6), minimum=1
            ),
            max_retries=_as_int(
                "monitoring", "max_retries", mon_data.get("max_retries", 3), minimum=0
            ),
            max_duration_seconds=_as_int(
                "monitoring",
                "max_duration_seconds",
                mon_data.get("max_duration_seconds", 3600),
                minimum=1,
            ),
            max_cost_usd=_as_float(
                "monitoring", "max_cost_usd", mon_data.get("max_cost_usd", 0.5), minimum=0.0
            ),
            max_steps=_as_int(
                "monitoring", "max_steps", mon_data.get("max_steps", 200), minimum=1
            ),
            max_tokens=_as_int(
                "monitoring", "max_tokens", mon_data.get("max_tokens", 100_000), minimum=1
            ),
            detect_agent_cycles=_as_bool(
                "monitoring",
                "detect_agent_cycles",
                mon_data.get("detect_agent_cycles", True),
            ),
            require_approval_to_resume=_as_bool(
                "monitoring",
                "require_approval_to_resume",
                mon_data.get("require_approval_to_resume", True),
            ),
        )

        sec_data = data.get("secrets", {})
        _check_keys(
            "secrets",
            sec_data,
            {"mode", "pii_action", "block_outbound", "extra_patterns"},
        )
        mode = _as_str("secrets", "mode", sec_data.get("mode", "quarantine"))
        if mode not in {"block", "quarantine", "redact"}:
            raise ConfigError("[secrets] mode must be block, quarantine, or redact")
        pii_action = _as_str("secrets", "pii_action", sec_data.get("pii_action", "redact"))
        if pii_action not in {"block", "quarantine", "redact", "allow"}:
            raise ConfigError("[secrets] pii_action must be block, quarantine, redact, or allow")
        raw_patterns = sec_data.get("extra_patterns", [])
        if not isinstance(raw_patterns, list):
            raise ConfigError("[secrets] extra_patterns must be an array of tables")
        extra_patterns: list[dict[str, str]] = []
        for index, item in enumerate(raw_patterns):
            if not isinstance(item, dict):
                raise ConfigError(f"[secrets] extra_patterns[{index}] must be a table")
            _check_keys(f"secrets.extra_patterns[{index}]", item, {"name", "pattern", "severity", "category"})
            name = _as_str("secrets", f"extra_patterns[{index}].name", item.get("name"))
            pattern = _as_str("secrets", f"extra_patterns[{index}].pattern", item.get("pattern"))
            severity = _as_str(
                "secrets", f"extra_patterns[{index}].severity", item.get("severity", "high")
            )
            category = _as_str(
                "secrets", f"extra_patterns[{index}].category", item.get("category", "secret")
            )
            if severity not in SEVERITIES:
                raise ConfigError(f"invalid severity in extra pattern {name!r}")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ConfigError(f"invalid regex in extra pattern {name!r}: {exc}") from exc
            extra_patterns.append(
                {"name": name, "pattern": pattern, "severity": severity, "category": category}
            )
        secrets = SecretsConfig(
            mode=mode,
            pii_action=pii_action,
            block_outbound=_as_bool(
                "secrets", "block_outbound", sec_data.get("block_outbound", True)
            ),
            extra_patterns=tuple(extra_patterns),
        )
        # Custom patterns are appended to the built-in detector set at scan time.

        audit_data = data.get("audit", {})
        _check_keys(
            "audit",
            audit_data,
            {"require_signatures", "sign_events", "key_dir"},
        )
        key_dir_raw = audit_data.get("key_dir")
        key_dir: str | None = None
        if key_dir_raw is not None:
            key_dir = _as_str("audit", "key_dir", key_dir_raw)
        audit = AuditConfig(
            require_signatures=_as_bool(
                "audit",
                "require_signatures",
                audit_data.get("require_signatures", False),
            ),
            sign_events=_as_bool(
                "audit", "sign_events", audit_data.get("sign_events", False)
            ),
            key_dir=key_dir,
        )

        sandbox_data = data.get("sandbox", {})
        _check_keys(
            "sandbox",
            sandbox_data,
            {
                "enabled",
                "default_profile",
                "policy_path",
                "identity",
                "require_dedicated_identity",
                "require_landlock",
                "require_seccomp",
                "require_namespaces",
                "require_cgroup",
                "require_network_namespace",
                "allow_unrestricted_network",
                "max_output_bytes",
                "keep_runs",
            },
        )
        profile = _as_str(
            "sandbox", "default_profile", sandbox_data.get("default_profile", "strict")
        )
        if profile not in {"strict", "workspace", "networked", "dev"}:
            raise ConfigError(
                "[sandbox] default_profile must be strict, workspace, networked, or dev"
            )
        policy_path = _as_str(
            "sandbox", "policy_path", sandbox_data.get("policy_path", "sandbox.toml")
        )
        if policy_path.startswith("/") or ".." in Path(policy_path).parts:
            raise ConfigError("[sandbox] policy_path must be a relative path inside the project")
        sandbox = SandboxConfig(
            enabled=_as_bool("sandbox", "enabled", sandbox_data.get("enabled", True)),
            default_profile=profile,
            policy_path=policy_path,
            identity=_as_str("sandbox", "identity", sandbox_data.get("identity", "agentvault-agent")),
            require_dedicated_identity=_as_bool(
                "sandbox",
                "require_dedicated_identity",
                sandbox_data.get("require_dedicated_identity", True),
            ),
            require_landlock=_as_bool(
                "sandbox", "require_landlock", sandbox_data.get("require_landlock", True)
            ),
            require_seccomp=_as_bool(
                "sandbox", "require_seccomp", sandbox_data.get("require_seccomp", True)
            ),
            require_namespaces=_as_bool(
                "sandbox",
                "require_namespaces",
                sandbox_data.get("require_namespaces", True),
            ),
            require_cgroup=_as_bool(
                "sandbox", "require_cgroup", sandbox_data.get("require_cgroup", True)
            ),
            require_network_namespace=_as_bool(
                "sandbox",
                "require_network_namespace",
                sandbox_data.get("require_network_namespace", True),
            ),
            allow_unrestricted_network=_as_bool(
                "sandbox",
                "allow_unrestricted_network",
                sandbox_data.get("allow_unrestricted_network", False),
            ),
            max_output_bytes=_as_int(
                "sandbox",
                "max_output_bytes",
                sandbox_data.get("max_output_bytes", 1_048_576),
                minimum=1024,
            ),
            keep_runs=_as_int(
                "sandbox", "keep_runs", sandbox_data.get("keep_runs", 20), minimum=1
            ),
        )

        cap_data = data.get("capabilities", {})
        _check_keys(
            "capabilities",
            cap_data,
            {
                "enabled",
                "require_leases",
                "default_ttl_minutes",
                "max_delegation_depth",
                "default_tool_budget",
                "max_tool_budget",
            },
        )
        capabilities = CapabilitiesConfig(
            enabled=_as_bool("capabilities", "enabled", cap_data.get("enabled", True)),
            require_leases=_as_bool(
                "capabilities",
                "require_leases",
                cap_data.get("require_leases", False),
            ),
            default_ttl_minutes=_as_float(
                "capabilities",
                "default_ttl_minutes",
                cap_data.get("default_ttl_minutes", 60.0),
                minimum=1.0,
            ),
            max_delegation_depth=_as_int(
                "capabilities",
                "max_delegation_depth",
                cap_data.get("max_delegation_depth", 3),
                minimum=0,
                maximum=64,
            ),
            default_tool_budget=_as_int(
                "capabilities",
                "default_tool_budget",
                cap_data.get("default_tool_budget", 1000),
                minimum=0,
            ),
            max_tool_budget=_as_int(
                "capabilities",
                "max_tool_budget",
                cap_data.get("max_tool_budget", 1_000_000),
                minimum=1,
            ),
        )

        config = cls(
            root=root_path,
            project_id=project_id,
            project_name=project_name,
            project_created_at=created_at,
            state=state,
            memory=memory,
            network=network,
            approvals=approvals,
            monitoring=monitoring,
            secrets=secrets,
            audit=audit,
            sandbox=sandbox,
            capabilities=capabilities,
        )
        return config

    # -- key location ------------------------------------------------------
    def resolve_key_dir(self, *, environ: dict[str, str] | None = None) -> Path:
        env = dict(os.environ if environ is None else environ)
        key_dir = env_value("KEY_DIR", environ=env)
        if key_dir:
            candidate = Path(key_dir).expanduser()
        elif self.audit.key_dir:
            candidate = Path(self.audit.key_dir).expanduser()
        else:
            data_home = Path(env.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
            candidate = data_home / "agentvault" / "keys"
        resolved = candidate.resolve()
        if is_within(resolved, self.root) and not env_flag(
            "ALLOW_INSECURE_KEYS", environ=env
        ):
            raise ConfigError(
                "refusing to store private keys inside the project repository",
                hint=(
                    "Choose a key directory outside the project (AGENTVAULT_KEY_DIR), "
                    "or set AGENTVAULT_ALLOW_INSECURE_KEYS=1 if you understand the risk."
                ),
            )
        return resolved

    # -- serialisation -----------------------------------------------------
    def to_toml(self) -> str:
        def q(value: str) -> str:
            return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

        def arr(values: tuple[str, ...]) -> str:
            return "[" + ", ".join(q(item) for item in values) + "]"

        lines = [
            "# AgentVault project configuration.",
            "# Unknown keys are rejected so a typo cannot silently weaken policy.",
            "",
            "[project]",
            f"id = {q(self.project_id)}",
            f"name = {q(self.project_name)}",
            f"created_at = {q(self.project_created_at)}",
            "",
            "[state]",
            f"protocol_version = {q(self.state.protocol_version)}",
            f"max_file_bytes = {self.state.max_file_bytes}",
            f"protected_paths = {arr(self.state.protected_paths)}",
            "require_approval_for_protected_changes = "
            + str(self.state.require_approval_for_protected_changes).lower(),
            "require_approval_for_unlock = "
            + str(self.state.require_approval_for_unlock).lower(),
            "require_approval_for_rollback = "
            + str(self.state.require_approval_for_rollback).lower(),
            "require_approval_for_import = "
            + str(self.state.require_approval_for_import).lower(),
            "",
            "[memory]",
            f"max_content_bytes = {self.memory.max_content_bytes}",
            f"max_evidence_items = {self.memory.max_evidence_items}",
            "require_evidence_for_verification = "
            + str(self.memory.require_evidence_for_verification).lower(),
            "allow_declared_evidence_for_verification = "
            + str(self.memory.allow_declared_evidence_for_verification).lower(),
            "conflict_blocks_promotion = "
            + str(self.memory.conflict_blocks_promotion).lower(),
            f"max_parent_refs = {self.memory.max_parent_refs}",
            "",
            "[network]",
            f"enabled = {str(self.network.enabled).lower()}",
            f"timeout_seconds = {self.network.timeout_seconds}",
            f"max_redirects = {self.network.max_redirects}",
            f"max_bytes = {self.network.max_bytes}",
            f"allow_hosts = {arr(self.network.allow_hosts)}",
            "",
            "[approvals]",
            f"default_ttl_minutes = {self.approvals.default_ttl_minutes}",
            "high_risk_requires_human = "
            + str(self.approvals.high_risk_requires_human).lower(),
            f"allow_self_approval = {str(self.approvals.allow_self_approval).lower()}",
            f"sign_approvals = {str(self.approvals.sign_approvals).lower()}",
            "",
            "[monitoring]",
            f"max_repeated_actions = {self.monitoring.max_repeated_actions}",
            f"max_handoff_depth = {self.monitoring.max_handoff_depth}",
            f"max_retries = {self.monitoring.max_retries}",
            f"max_duration_seconds = {self.monitoring.max_duration_seconds}",
            f"max_cost_usd = {self.monitoring.max_cost_usd}",
            f"max_steps = {self.monitoring.max_steps}",
            f"max_tokens = {self.monitoring.max_tokens}",
            "detect_agent_cycles = " + str(self.monitoring.detect_agent_cycles).lower(),
            "require_approval_to_resume = "
            + str(self.monitoring.require_approval_to_resume).lower(),
            "",
            "[secrets]",
            f"mode = {q(self.secrets.mode)}",
            f"pii_action = {q(self.secrets.pii_action)}",
            f"block_outbound = {str(self.secrets.block_outbound).lower()}",
            "",
            "[audit]",
            f"require_signatures = {str(self.audit.require_signatures).lower()}",
            f"sign_events = {str(self.audit.sign_events).lower()}",
            "",
            "[sandbox]",
            f"enabled = {str(self.sandbox.enabled).lower()}",
            f"default_profile = {q(self.sandbox.default_profile)}",
            f"policy_path = {q(self.sandbox.policy_path)}",
            f"identity = {q(self.sandbox.identity)}",
            "require_dedicated_identity = "
            + str(self.sandbox.require_dedicated_identity).lower(),
            f"require_landlock = {str(self.sandbox.require_landlock).lower()}",
            f"require_seccomp = {str(self.sandbox.require_seccomp).lower()}",
            f"require_namespaces = {str(self.sandbox.require_namespaces).lower()}",
            f"require_cgroup = {str(self.sandbox.require_cgroup).lower()}",
            "require_network_namespace = "
            + str(self.sandbox.require_network_namespace).lower(),
            "allow_unrestricted_network = "
            + str(self.sandbox.allow_unrestricted_network).lower(),
            f"max_output_bytes = {self.sandbox.max_output_bytes}",
            f"keep_runs = {self.sandbox.keep_runs}",
            "",
            "[capabilities]",
            f"enabled = {str(self.capabilities.enabled).lower()}",
            f"require_leases = {str(self.capabilities.require_leases).lower()}",
            f"default_ttl_minutes = {self.capabilities.default_ttl_minutes}",
            f"max_delegation_depth = {self.capabilities.max_delegation_depth}",
            f"default_tool_budget = {self.capabilities.default_tool_budget}",
            f"max_tool_budget = {self.capabilities.max_tool_budget}",
        ]
        if self.audit.key_dir:
            lines.append(f"key_dir = {q(self.audit.key_dir)}")
        if self.approvals.extra_risk:
            lines.append("")
            lines.append("[approvals.extra_risk]")
            for operation, risk in sorted(self.approvals.extra_risk.items()):
                lines.append(f"{q(operation)} = {q(risk)}")
        if self.secrets.extra_patterns:
            for item in self.secrets.extra_patterns:
                lines.extend(
                    [
                        "",
                        "[[secrets.extra_patterns]]",
                        f"name = {q(item['name'])}",
                        f"pattern = {q(item['pattern'])}",
                        f"severity = {q(item.get('severity', 'high'))}",
                        f"category = {q(item.get('category', 'secret'))}",
                    ]
                )
        lines.append("")
        return "\n".join(lines)

    @classmethod
    def create_default(cls, root: str | Path, *, name: str | None = None) -> "Config":
        root_path = Path(root).expanduser().resolve()
        project_id = new_id("prj", bytes_count=8)
        return cls(
            root=root_path,
            project_id=project_id,
            project_name=name or root_path.name or "agentvault-project",
            project_created_at=now_iso(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "project": {
                "id": self.project_id,
                "name": self.project_name,
                "created_at": self.project_created_at,
            },
            "state": {
                "protocol_version": self.state.protocol_version,
                "max_file_bytes": self.state.max_file_bytes,
                "protected_paths": list(self.state.protected_paths),
                "require_approval_for_protected_changes": self.state.require_approval_for_protected_changes,
                "require_approval_for_unlock": self.state.require_approval_for_unlock,
                "require_approval_for_rollback": self.state.require_approval_for_rollback,
                "require_approval_for_import": self.state.require_approval_for_import,
            },
            "memory": {
                "max_content_bytes": self.memory.max_content_bytes,
                "max_evidence_items": self.memory.max_evidence_items,
                "require_evidence_for_verification": self.memory.require_evidence_for_verification,
                "allow_declared_evidence_for_verification": self.memory.allow_declared_evidence_for_verification,
                "conflict_blocks_promotion": self.memory.conflict_blocks_promotion,
                "max_parent_refs": self.memory.max_parent_refs,
            },
            "network": {
                "enabled": self.network.enabled,
                "timeout_seconds": self.network.timeout_seconds,
                "max_redirects": self.network.max_redirects,
                "max_bytes": self.network.max_bytes,
                "allow_hosts": list(self.network.allow_hosts),
            },
            "approvals": {
                "default_ttl_minutes": self.approvals.default_ttl_minutes,
                "high_risk_requires_human": self.approvals.high_risk_requires_human,
                "allow_self_approval": self.approvals.allow_self_approval,
                "sign_approvals": self.approvals.sign_approvals,
                "extra_risk": dict(self.approvals.extra_risk),
            },
            "monitoring": {
                "max_repeated_actions": self.monitoring.max_repeated_actions,
                "max_handoff_depth": self.monitoring.max_handoff_depth,
                "max_retries": self.monitoring.max_retries,
                "max_duration_seconds": self.monitoring.max_duration_seconds,
                "max_cost_usd": self.monitoring.max_cost_usd,
                "max_steps": self.monitoring.max_steps,
                "max_tokens": self.monitoring.max_tokens,
                "detect_agent_cycles": self.monitoring.detect_agent_cycles,
                "require_approval_to_resume": self.monitoring.require_approval_to_resume,
            },
            "secrets": {
                "mode": self.secrets.mode,
                "pii_action": self.secrets.pii_action,
                "block_outbound": self.secrets.block_outbound,
                "extra_patterns": list(self.secrets.extra_patterns),
            },
            "audit": {
                "require_signatures": self.audit.require_signatures,
                "sign_events": self.audit.sign_events,
                "key_dir": self.audit.key_dir,
            },
            "sandbox": {
                "enabled": self.sandbox.enabled,
                "default_profile": self.sandbox.default_profile,
                "policy_path": self.sandbox.policy_path,
                "identity": self.sandbox.identity,
                "require_dedicated_identity": self.sandbox.require_dedicated_identity,
                "require_landlock": self.sandbox.require_landlock,
                "require_seccomp": self.sandbox.require_seccomp,
                "require_namespaces": self.sandbox.require_namespaces,
                "require_cgroup": self.sandbox.require_cgroup,
                "require_network_namespace": self.sandbox.require_network_namespace,
                "allow_unrestricted_network": self.sandbox.allow_unrestricted_network,
                "max_output_bytes": self.sandbox.max_output_bytes,
                "keep_runs": self.sandbox.keep_runs,
            },
            "capabilities": {
                "enabled": self.capabilities.enabled,
                "require_leases": self.capabilities.require_leases,
                "default_ttl_minutes": self.capabilities.default_ttl_minutes,
                "max_delegation_depth": self.capabilities.max_delegation_depth,
                "default_tool_budget": self.capabilities.default_tool_budget,
                "max_tool_budget": self.capabilities.max_tool_budget,
            },
        }


def find_project_root(start: str | Path | None = None) -> Path:
    """Walk up from ``start`` looking for agentvault.toml."""

    current = Path(start or os.getcwd()).expanduser().resolve()
    for candidate in [current, *current.parents]:
        if (candidate / "agentvault.toml").is_file():
            return candidate
    raise ConfigError(
        f"no AgentVault project found from {current}",
        hint="Run 'agentvault init' to create one, or pass --project PATH.",
    )


def is_initialized(root: str | Path) -> bool:
    root_path = Path(root)
    return (root_path / "agentvault.toml").is_file() and (root_path / "state.lock.json").is_file()
