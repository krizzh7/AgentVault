# Sandbox

The sandbox is an optional Linux backend that confines an agent **process**. It
is not the integrity model; it is the execution boundary. The integrity model
works without it.

The sandbox is operated by a human or administrator. Agents run inside it and
can never create, weaken or launch one. `sandbox run --actor agent:*` exits 3.

## Readiness

```bash
agentvault sandbox doctor --require-sandbox
agentvault sandbox identity show
agentvault sandbox identity ensure     # as root, once
```

Required controls on a strict Linux host:

| Control | Provided by |
| --- | --- |
| namespaces | bubblewrap (`bwrap`) |
| identity drop | `setpriv` + dedicated `agentvault-agent` UID/GID |
| filesystem confinement | Landlock LSM |
| syscall filtering | seccomp-BPF |
| resource limits | rlimits + cgroup v2 |
| network isolation | network namespace, veth, nftables |

If any required control is missing, launch is refused. There is no silent
fallback to a weaker mode.

## Profiles

| Profile | Network | Identity | cgroup | Intended use |
| --- | --- | --- | --- | --- |
| `strict` | offline | dedicated | required | default production profile |
| `workspace` | offline | dedicated | required | project read-only at `/workspace` |
| `networked` | allow-list | dedicated | required | explicit egress destinations |
| `dev` | offline | current user | optional | unprivileged development |

For the `dev` profile bubblewrap uses a user namespace and `no_new_privs`; the
launcher requires that the UID is unchanged, not that it is dedicated.

## Policy file

`sandbox.toml` in the project root is loaded over the selected profile. Unknown
keys are rejected so a typo cannot weaken the policy.

```toml
[profile]
name = "networked"          # strict | workspace | networked | dev

[network]
mode = "allowlist"          # offline | allowlist | unrestricted
allow_private = false       # private ranges require explicit opt-in
allow_metadata = false      # 169.254.169.254 and friends
allow_unrestricted = false  # must also be enabled in agentvault.toml
allow = [
  "pypi.org:443",
  { host = "10.0.0.5", port = 5432, protocol = "tcp", allow_private = true },
]

[filesystem]
# read/write/execute paths are relative to the project root and must exist.
read = ["data/handbook"]
write = ["scratch"]
execute = ["tools/agent"]
# deny may be relative to the project or an absolute host path.
deny = ["credentials", ".env.local"]
include_project_readonly = true

[resources]
cpu_seconds = 30
cpu_percent = 100
memory_mb = 512
pids = 128
timeout_seconds = 60
file_size_mb = 64
open_files = 256

[seccomp]
extra_deny = ["io_uring_setup"]
kill_on_violation = false

[identity]
name = "agentvault-agent"
```

The plan and its digest cover every mount, Landlock rule, seccomp entry, rlimit,
cgroup limit, network destination and resource value.

## What the process sees

Inside the mount namespace:

- `/usr`, `/lib`, `/bin`, `/sbin` read-only;
- a minimal `/etc` bound file by file (`passwd`, `group`, `nsswitch.conf`,
  resolver files in networked modes, CA bundles); `/etc/shadow` is absent;
- private `/proc`, `/dev`, `/run`, `/tmp`, `/var/tmp`, `/dev/shm`;
- `/work` is the only writable scratch directory;
- the project is read-only at `/workspace`;
- `.agentvault`, `state.lock.json`, `agentvault.toml`, `sandbox.toml`, keys,
  audit data, `.git`, `.ssh`, `.aws`, `.gnupg`, `.venv` and secret file patterns
  are masked;
- Landlock grants only the paths required by the plan;
- host D-Bus, Docker sockets and GPU devices are absent.

## Launch order

1. Reject agent principals.
2. Load the policy and check unrestricted-network authorization.
3. Resolve the dedicated identity; refuse non-dedicated or root.
4. Probe capabilities; refuse if anything required is missing.
5. Build and seal the plan.
6. Prepare the network namespace and cgroup.
7. Run bubblewrap with new namespaces and allow-listed mounts.
8. `setpriv` drops UID/GID, clears groups and capabilities, sets `no_new_privs`.
9. The jail verifies identity markers, applies rlimits, Landlock and seccomp,
   checks the network namespace, and writes a status bound to the plan digest.
10. Only then does the jail `exec` the target.
11. The controller enforces the wall-clock timeout, kills the process group,
    verifies the status and all controls, cleans up and audits the run.

Any failure before step 10 exits 125 and the target never executes.

## Network

- `offline`: new network namespace with loopback only.
- `allowlist`: veth pair, nftables output chain with `policy drop`, only resolved
  IPv4 `address:port/protocol` rules accepted. Name resolution happens in the
  trusted controller; there is no DNS inside the sandbox. A live denial probe
  must succeed before the target starts.
- `unrestricted`: requires `allow_unrestricted = true` in the policy **and**
  `[sandbox] allow_unrestricted_network = true` in `agentvault.toml` **and**
  `--allow-unrestricted-network`. It is explicitly not isolated.

Private, loopback and cloud-metadata destinations are refused unless explicitly
allowed. IPv6 is not available in allowlist mode.

## Resources

- rlimits: CPU seconds, address space, processes, open files, file size, core;
- cgroup v2: `memory.max`, `memory.swap.max=0`, `memory.oom.group=1`, `pids.max`,
  `cpu.max`;
- limits are read back; a limit that cannot be read back is not reported as
  applied;
- a wall-clock timeout kills the whole process group;
- output is capped and truncation is reported.

## What `enforcement_verified` means

A run is verified only when:

- the jail status exists and matches the run id and plan digest;
- the DAC markers prove the identity change;
- `CapEff` is zero (or, for the unprivileged `dev` path, a user-namespace
  mapping plus `no_new_privs`);
- Landlock and seccomp report enforced;
- the network namespace check passed;
- rlimits were applied;
- the jail did not exit with its refusal code 125.

The status file is written by the jail **before** the target starts. A target
cannot manufacture a success status that did not happen.

## Threat model and limitations

In scope: an agent reading host credentials, the project database or keys;
writing outside `/work`; escaping via namespaces, mounts, ptrace, BPF, keyrings or
io_uring; reaching the network; changing protected state; self-approving; looping.

Out of scope: compromised host root or kernel, a compromised controller, physical
access, side channels, and actively malicious code that the operator deliberately
allow-lists as an executable.

Known limitations:

- seccomp is a deny-list, not an exhaustive allow-list;
- Landlock does not revoke file descriptors already opened by the controller;
- the egress allow-list is IPv4-only;
- there is no per-directory disk quota (`RLIMIT_FSIZE` and tmpfs are used);
- systemd is detected but not used as a backend;
- unrestricted mode is not isolation;
- the sandbox is not a substitute for a VM for hostile multi-tenant code.

See [SECURITY.md](../SECURITY.md) for the reporting process and the full threat
model.
