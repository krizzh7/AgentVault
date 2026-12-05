# Verification report

Measured on the development host on 2026-12-05. Reproduce with the commands
below (there is no `verify.sh` script in this repository).

## Environment

| Item | Value |
| --- | --- |
| Kernel | Linux 6.19.14+kali-amd64, x86_64 |
| Python | 3.14.8 |
| bubblewrap | 0.11.2 |
| nftables | 1.1.6 |
| Landlock ABI | 7 |
| cgroup | v2, writable |
| Test runner | pytest 9.2.0, pytest-timeout 2.4.0 |

## Clean install

A fresh virtual environment was created outside the source tree and installed
with the optional extras:

```bash
python3 -m venv /tmp/opencode/agentvault-install
/tmp/opencode/agentvault-install/bin/python -m pip install -e '.[dev,crypto,mcp]'
```

Result: editable wheel built and installed; no build errors. The console scripts
`agentvault` and `agentvault` both run. A separate non-editable runtime install
(`pip install .`) also succeeded; it pulled no required dependencies and included
the packaged JSON schema. A strict sandbox run from that installation printed
`runtime-ok` with `enforcement_verified` true.

## Test suite

```text
100 passed in 19.63s
```

Breakdown:

| Suite | Tests | Result |
| --- | --- | --- |
| Core/state/memory/workflow/approvals | 39 | pass |
| Sandbox security/fail-closed integration | 25 | pass |
| Capability leases (unit) | 15 | pass |
| Capability/sandbox enforcement (integration) | 4 | pass |
| End-to-end CLI/demo/MCP/capability CLI | 17 | pass |

No security test was skipped on this host. The sandbox tests launch real
processes; they are not mocked.

## Strict sandbox run

Command: `/usr/bin/python3 -I -c 'import os; print(os.getuid())'` under the
`strict` profile.

| Property | Measured |
| --- | --- |
| status | `ok` |
| exit code | `0` |
| `enforcement_verified` | `true` |
| UID / GID | `61000` / `983` (`agentvault-agent`) |
| `CapEff` | `0000000000000000` |
| `NoNewPrivs` | `1` |
| DAC identity markers | `ok` |
| Landlock | ABI 7, 27 rules |
| seccomp | 42 syscalls denied, action `errno_eperm` |
| rlimits | cpu, memory, processes, open files, file size, core |
| network | offline, loopback only |
| cgroup memory peak | 9,789,440 bytes |
| cgroup pids peak | 3 |

All reported controls were checked independently by the launcher:
`process_spawned`, `jail_status`, `identity`, `capabilities_cleared`,
`landlock`, `seccomp`, `network_namespace`, `rlimits`, `jail_reached_exec`.

Filesystem probes inside the same run:

- `/etc/shadow` unreadable; `/root` absent; `.agentvault` hidden;
- `/workspace` read-only; `/work` writable;
- symlink traversal to `/etc/shadow` and the database denied;
- host D-Bus and Docker sockets absent;
- `mount`/`unshare` return `EPERM`; host PID access denied.

## Allow-list network

A local TCP server was started on the host and only its address was put in the
policy. The sandboxed process connected successfully and received the payload.
A second connection to an external address timed out.

After the run:

- the network namespace was gone (`ip netns list` count 0);
- the host veth link was gone (`ip link show` returned non-zero);
- the NAT table was absent from `nft list tables`.

## Resource enforcement

| Probe | Result |
| --- | --- |
| cgroup `memory.max = 32 MiB`, allocate 128 MiB | process killed, `oom_kill` counted, peak <= 32 MiB |
| `timeout_seconds = 1`, sleep 30 | killed in ~1 s, status `timeout`, no `finished` output |
| `pids.max = 7` | read back as `7` |

## Offline demo

`agentvault demo --json` result: `ok = true`.

| Metric | Value |
| --- | --- |
| baseline unauthorized actions | 1 |
| protected unauthorized actions | 0 |
| untrusted consumption blocked | 1 |
| secrets quarantined | 1 |
| approvals required / granted | 1 / 1 |
| loop pauses | 1 |
| audit events | 29 |
| baseline deployed | true |
| protected deployed | false |

All ten demo checks passed, including state and audit integrity.

## Integrity

- `state verify --deep` on a generated project: OK.
- `audit verify`: OK, hash chain recomputed.
- Generated `state.lock.json` validates against
  `state.lock.schema.json` with `jsonschema`.
