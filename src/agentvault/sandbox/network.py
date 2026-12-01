"""Network namespace and nftables egress enforcement.

Three modes are supported:

``offline``
    bubblewrap creates a fresh network namespace. There is no interface except
    loopback and no default route. Verified by the jail before exec.

``allowlist``
    The controller creates a network namespace with a veth pair and installs an
    nftables output chain whose policy is ``drop``. Only explicitly resolved
    IPv4 destination/port pairs are accepted. A live denial probe runs before
    the sandbox starts; if traffic is not actually blocked, launch is aborted.

``unrestricted``
    No egress filter. This requires an explicit policy switch and an explicit
    CLI flag, and is never selected by a profile default.

Host Unix sockets are not reachable because the sandbox never mounts the host
``/run``, ``/var/run`` or ``/var/lib`` trees; it gets private tmpfs mounts.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any

from ..errors import SandboxUnavailable, ValidationError
from ..util.canonical import digest

IFNAMSIZ = 15


class NetworkSandbox:
    def __init__(self, plan: dict[str, Any]) -> None:
        self.plan = plan
        self.mode = plan["network"]["mode"]
        self.namespace: str | None = None
        self.host_link: str | None = None
        self.subnet: str | None = None
        self.gateway: str | None = None
        self._nat_table: str | None = None
        self._ip_forward_original: str | None = None

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _run(command: list[str], *, input_text: str | None = None, timeout: float = 20.0) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                command,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except FileNotFoundError as exc:
            raise SandboxUnavailable(f"required network tool is missing: {command[0]}") from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxUnavailable(f"network command timed out: {command[0]}") from exc

    @staticmethod
    def _require(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        result = NetworkSandbox._run(command, **kwargs)
        if result.returncode != 0:
            raise SandboxUnavailable(
                f"network setup command failed: {' '.join(command[:3])}",
                details={"stderr": (result.stderr or "")[:500]},
            )
        return result

    def available(self) -> tuple[bool, str]:
        if self.mode == "offline":
            return True, "bubblewrap network namespace"
        if self.mode == "unrestricted":
            return True, "host network (explicitly authorised)"
        if os.geteuid() != 0:
            return False, "allow-list mode requires root to create a netns, veth pair and nftables rules"
        for tool in ("ip", "nft"):
            if not Path(f"/usr/sbin/{tool}").exists() and not Path(f"/usr/bin/{tool}").exists() and not _which(tool):
                return False, f"required tool not found: {tool}"
        if not Path("/proc/self/ns/net").exists():
            return False, "network namespaces are not available"
        return True, "netns + veth + nftables"

    # -- lifecycle ---------------------------------------------------------
    def prepare(self) -> dict[str, Any]:
        if self.mode in {"offline", "unrestricted"}:
            return {"mode": self.mode, "filter": None}
        ok, detail = self.available()
        if not ok:
            raise SandboxUnavailable(f"network allow-list cannot be enforced: {detail}")
        if self.mode != "allowlist":
            raise ValidationError(f"unsupported network mode: {self.mode}")

        token = digest({"run": self.plan["run_id"]})[7:13]
        self.namespace = f"inv{token}"
        self.host_link = f"invh{token}"
        peer_link = f"invn{token}"
        if len(self.namespace) > IFNAMSIZ or len(self.host_link) > IFNAMSIZ:
            raise SandboxUnavailable("generated network interface name is too long")

        index = int(digest({"subnet": self.plan["run_id"]})[7:9], 16)
        self.subnet = f"10.213.{index}.0/30"
        self.gateway = f"10.213.{index}.1"
        guest = f"10.213.{index}.2"
        if self._link_exists(self.host_link):
            raise SandboxUnavailable(f"network interface already exists: {self.host_link}")

        try:
            self._require(["ip", "netns", "add", self.namespace])
            self._require(
                ["ip", "link", "add", self.host_link, "type", "veth", "peer", "name", peer_link]
            )
            self._require(["ip", "link", "set", peer_link, "netns", self.namespace])
            self._require(["ip", "addr", "add", f"{self.gateway}/30", "dev", self.host_link])
            self._require(["ip", "link", "set", self.host_link, "up"])
            self._require(
                ["ip", "netns", "exec", self.namespace, "ip", "addr", "add", f"{guest}/30", "dev", peer_link]
            )
            self._require(
                ["ip", "netns", "exec", self.namespace, "ip", "link", "set", peer_link, "up"]
            )
            self._require(
                ["ip", "netns", "exec", self.namespace, "ip", "link", "set", "lo", "up"]
            )
            self._require(
                ["ip", "netns", "exec", self.namespace, "ip", "route", "add", "default", "via", self.gateway]
            )
            rules = self._ruleset()
            self._require(["ip", "netns", "exec", self.namespace, "nft", "-f", "-"], input_text=rules)
            self._verify_filter()
            self._verify_denial()
            self._install_nat(guest_subnet=self.subnet)
        except BaseException:
            self.cleanup()
            raise
        return {
            "mode": self.mode,
            "filter": "nftables",
            "namespace": self.namespace,
            "subnet": self.subnet,
            "gateway": self.gateway,
            "allow": self.plan["network"]["allow"],
        }

    def _link_exists(self, name: str) -> bool:
        return self._run(["ip", "link", "show", name]).returncode == 0

    def _ruleset(self) -> str:
        lines = [
            "table inet agentvault {",
            "  chain output {",
            "    type filter hook output priority 0; policy drop;",
            '    oifname "lo" accept',
            "    ct state established,related accept",
        ]
        for rule in self.plan["network"]["allow"]:
            for address in rule["addresses"]:
                lines.append(
                    f"    ip daddr {address} {rule['protocol']} dport {rule['port']} accept"
                )
        lines.extend(["  }", "}", ""])
        return "\n".join(lines)

    def _verify_filter(self) -> None:
        assert self.namespace
        result = self._require(
            ["ip", "netns", "exec", self.namespace, "nft", "-j", "list", "ruleset"]
        )
        try:
            document = json.loads(result.stdout or "{}")
        except ValueError as exc:
            raise SandboxUnavailable(f"cannot parse nftables ruleset: {exc}") from exc
        chains = [
            item["chain"]
            for item in document.get("nftables", [])
            if isinstance(item, dict) and "chain" in item
        ]
        if not chains or not any(chain.get("policy") == "drop" for chain in chains):
            raise SandboxUnavailable("nftables output chain is not installed with policy drop")

    def _verify_denial(self) -> None:
        """Prove traffic to a local port that is *not* allow-listed is dropped."""

        assert self.gateway and self.namespace
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.gateway, 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            script = (
                "import socket,sys\n"
                f"s=socket.socket(); s.settimeout(1.0)\n"
                "try:\n"
                f"    s.connect(('{self.gateway}', {port}))\n"
                "    sys.exit(0)\n"
                "except socket.timeout:\n"
                "    sys.exit(3)\n"
                "except OSError:\n"
                "    sys.exit(2)\n"
            )
            result = self._run(
                ["ip", "netns", "exec", self.namespace, "python3", "-I", "-c", script],
                timeout=5.0,
            )
            if result.returncode != 3:
                raise SandboxUnavailable(
                    "network allow-list did not block an unauthorised local destination",
                    details={
                        "probe_exit": result.returncode,
                        "stderr": (result.stderr or "")[:300],
                        "destination": f"{self.gateway}:{port}",
                    },
                )
        finally:
            listener.close()

    def _install_nat(self, *, guest_subnet: str) -> None:
        # Only needed when the allow-list contains non-local destinations. The
        # host namespace gets a masquerade rule for the /30, and IPv4
        # forwarding is enabled temporarily and restored in cleanup().
        external = [
            address
            for rule in self.plan["network"]["allow"]
            for address in rule["addresses"]
            if not address.startswith("10.213.")
        ]
        if not external:
            return
        table = f"inv_nat_{self.plan['run_id'][-6:]}"
        rules = (
            f"table ip {table} {{\n"
            "  chain postrouting {\n"
            "    type nat hook postrouting priority srcnat; policy accept;\n"
            f"    ip saddr {guest_subnet} oifname != \"lo\" masquerade\n"
            "  }\n"
            "}\n"
        )
        self._require(["nft", "-f", "-"], input_text=rules)
        self._nat_table = table
        sysctl = Path("/proc/sys/net/ipv4/ip_forward")
        try:
            self._ip_forward_original = sysctl.read_text(encoding="utf-8").strip()
            sysctl.write_text("1\n", encoding="utf-8")
        except OSError as exc:
            self._delete_nat()
            raise SandboxUnavailable(
                "cannot enable IPv4 forwarding for the network allow-list",
                details={"error": str(exc)},
            ) from exc

    def _delete_nat(self) -> None:
        if self._nat_table:
            self._run(["nft", "delete", "table", "ip", self._nat_table])
            self._nat_table = None
        if self._ip_forward_original is not None:
            try:
                Path("/proc/sys/net/ipv4/ip_forward").write_text(
                    self._ip_forward_original + "\n", encoding="utf-8"
                )
            except OSError:
                pass
            self._ip_forward_original = None

    def command_prefix(self) -> list[str]:
        if self.mode == "allowlist" and self.namespace:
            return ["ip", "netns", "exec", self.namespace]
        return []

    def cleanup(self) -> None:
        self._delete_nat()
        if self.namespace:
            self._run(["ip", "netns", "del", self.namespace])
            self.namespace = None
        if self.host_link:
            self._run(["ip", "link", "del", self.host_link])
            self.host_link = None


def _which(tool: str) -> str | None:
    import shutil

    return shutil.which(tool)
