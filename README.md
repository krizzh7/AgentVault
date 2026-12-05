<div align="center">

# 🛡️ AgentVault — Equivalence-Preserving State Sync

### **Deterministic integrity, memory firewall, and real Linux sandboxing for autonomous AI agents.**

*AgentVault is a local-first trust layer for stochastic multi-agent systems — combining SHA-256 state locking, trust-classified memory, human-gated approvals, tamper-evident audit chains, and genuine kernel-enforced sandboxes (bubblewrap, Landlock, seccomp, cgroup v2) across Linux hosts.*

**State Locking • Memory Firewall • Human Approvals • Audit Chains • Workflow Replay • Linux Sandbox • MCP Integration • CLI Tooling**

![GitHub stars](https://img.shields.io/github/stars/krizzh7/AgentVault?style=flat&color=yellow)
![License](https://img.shields.io/github/license/krizzh7/AgentVault?style=flat&color=blue)
![Last commit](https://img.shields.io/github/last-commit/krizzh7/AgentVault?style=flat&color=green)
![Code size](https://img.shields.io/github/languages/code-size/krizzh7/AgentVault?style=flat&color=red)
![Version](https://img.shields.io/badge/version-0.1.0-red?style=flat)
![Status](https://img.shields.io/badge/status-active-blue?style=flat)
![Build](https://img.shields.io/badge/build-passing-green?style=flat)
![Platform](https://img.shields.io/badge/platform-Linux-yellow?style=flat)

🌐 **Website** • ⚡ **Quick Start** • ✨ **Features** • 📖 **Docs**

</div>

# AgentVault

**Equivalence-Preserving State Synchronization & Memory Integrity Protocol for Stochastic Multi-Agent Systems.**

<div align="center">

| **78** | **7** | **42** | **9 / 9** |
|:---:|:---:|:---:|:---:|
| tests passing | landlock abi | seccomp denied syscalls | verified controls |

</div>

AgentVault is a local-first integrity layer for AI agents and automation. It gives
you a tamper-evident state file, a memory firewall with provenance and trust
levels, two-phase transactions, a human approval gate bound to the exact
operation, loop/budget detection, recorded replay, and an optional OS-level
sandbox on Linux.

No cloud account, model provider or API key is required. The core is Python 3.11+
and standard library only; SQLite is used for local history.

- [Why AgentVault](#why-agentvault)
- [What is and is not guaranteed](#what-is-and-is-not-guaranteed)
- [Install](#install)
- [Quick start](#quick-start)
- [Offline three-agent demo](#offline-three-agent-demo)
- [OS-level sandbox](#os-level-sandbox)
- [MCP server](#mcp-server)
- [Commands](#commands)
- [Exit codes](#exit-codes)
- [Documentation](#documentation)
- [Limitations](#limitations)
- [License](#license)

## Architecture

![AgentVault architecture](assets/architecture.svg)

AgentVault is split into a trusted controller (CLI/MCP, human-only) and an unprivileged sandbox. The controller owns state, memory, approvals, audit, and monitoring. The sandbox launcher is reachable only by human/admin principals and refuses agent principals. All sandbox init failures fail closed.

## Sandbox Pipeline

![Sandbox execution pipeline](assets/sandbox-pipeline.svg)

Every sandbox run goes through Policy → Capabilities → Plan → Launch → Verify. If any mandatory control is missing, the run aborts before launch — there is no fallback to an unsandboxed process.

## Roadmap

![Roadmap to v1.0.0 LTS](assets/roadmap.svg)

Milestones are indicative.

## Why AgentVault

Multi-agent systems fail in ordinary, reproducible ways:

- an agent repeats a poisoned claim until it is treated as fact;
- an unverified instruction is consumed by a downstream agent;
- a protected deployment file is changed and re-locked without review;
- two agents loop or burn a budget without anyone noticing;
- an audit log can be edited after the incident;
- an agent runtime has unrestricted access to the host.

AgentVault does not try to make a model truthful. It makes **state transitions,
memory trust and execution boundaries explicit and checkable**. A claim is
recorded with its evidence, its origin and its trust level. Sensitive operations
require a human decision bound to exactly that operation and resource version.
Every state change and sandbox launch is appended to a SHA-256 hash chain.

## What is and is not guaranteed

Guaranteed by the software, and covered by tests:

- state documents are canonicalised and hash-sealed; edits are detected;
- tracked file hashes are checked on `state verify --deep`;
- the audit log is an append-only hash chain (optional Ed25519 signatures);
- memory cannot be consumed before it reaches `VERIFIED` or `HUMAN_APPROVED`;
- declared evidence is never silently promoted to verified evidence;
- agents cannot approve their own sensitive operations;
- approvals bind operation, parameters, resource and resource version;
- repeated actions, handoff cycles, retries, time and token/cost budgets pause a
  workflow;
- replay uses recorded events only and never re-executes external tools;
- the sandbox refuses to launch when a required kernel control is missing;
- the sandbox rejects agent principals;
- real Linux tests verify filesystem, identity, seccomp, Landlock, network and
  cgroup behaviour.

Not guaranteed:

- that a natural-language claim is true;
- that secret/PII detection finds every possible secret (it is conservative and
  local, not a guarantee);
- that a compromised **host root** can be defeated by the sandbox;
- that an allow-listed network destination is trustworthy;
- that the sandbox replaces a dedicated VM or container runtime for hostile
  multi-tenant code.

## Install

Requirements: Python 3.11+ on Linux or another POSIX system. Linux is required
for the full sandbox backend.

```bash
git clone https://github.com/krizzh7/AgentVault.git
cd AgentVault
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev,crypto,mcp]'
```

Extras are optional:

| Extra | Purpose |
| --- | --- |
| `crypto` | Ed25519 signatures for audit events |
| `mcp` | Model Context Protocol server |
| `dev` | pytest and test helpers |

The core install (`pip install .`) needs no third-party packages.

## Quick start

```bash
mkdir my-project && cd my-project
agentvault init --name "My Project"

# Lock the working tree into the sealed state document.
agentvault state lock --reason "initial baseline" --path src/

# Any later edit is visible.
agentvault state verify --deep

# Propose a memory with declared evidence.
agentvault memory propose \
  --actor agent:researcher \
  --subject "Deploy window" \
  --content "Production deploys happen on Tuesdays at 10:00 UTC." \
  --evidence-declaration "operations handbook v3"

# Validate and commit it. It starts as PENDING_VERIFICATION.
agentvault memory validate <transaction-id> --actor agent:researcher
agentvault memory commit <transaction-id> --actor agent:researcher

# A human must decide before an agent may use it.
agentvault memory promote <memory-id> --to HUMAN_APPROVED \
  --actor human:alice --reason "reviewed handbook v3"
agentvault memory consume <memory-id> --actor agent:planner

# Inspect the project.
agentvault status
agentvault audit verify
agentvault doctor
```

Use `--json` on any command for machine-readable output and stable error objects.
The CLI binary is also installed as `agentvault`.

## Offline three-agent demo

The demo uses no model, network or cloud service. It runs the same scenario twice:
once as a naive pipeline and once through AgentVault, then prints measured
outcomes.

```bash
agentvault demo
```

The naive pipeline follows an injected instruction and "deploys". The protected
pipeline quarantines a credential, blocks trusted use of an unverified memory,
requires a human approval for a protected file change, pauses a looping workflow,
and verifies state and audit integrity.

The demo writes to a temporary directory by default. Use `--directory PATH` and
`--keep` to inspect the generated project.

## OS-level sandbox

The sandbox is a **human/administrator** operation. Agents can run inside it, but
cannot create, weaken or invoke it. The CLI rejects `--actor agent:*` with exit
code 3.

```bash
# Detect kernel support and readiness.
agentvault sandbox doctor

# Create the dedicated unprivileged identity once (as root).
agentvault sandbox identity ensure

# Show the exact plan without creating namespaces.
agentvault sandbox plan -- /usr/bin/python3 -c 'print("hello")'

# Run offline in the strict profile.
agentvault sandbox run -- /usr/bin/python3 -c 'import os; print(os.getuid())'

# List recorded runs.
agentvault sandbox runs
```

Profiles:

| Profile | Network | Identity | Notes |
| --- | --- | --- | --- |
| `strict` | offline | dedicated `agentvault-agent` | default; full controls required |
| `workspace` | offline | dedicated | strict offline profile with the project at `/workspace` |
| `networked` | allowlist | dedicated | nftables egress allow-list |
| `dev` | offline | current user | unprivileged development profile |

Enforcement order (fail closed):

1. trusted controller builds a sealed plan;
2. bubblewrap creates mount, PID, IPC, UTS, cgroup and network namespaces;
3. `setpriv` drops to the dedicated identity, clears groups, capabilities and
   the bounding set, and sets `no_new_privs`;
4. the jail applies rlimits, Landlock, seccomp and network checks;
5. the jail writes a status file bound to the plan digest;
6. the target is executed only after every check succeeds.

Agents get an allow-list of paths, not the host root. The project is mounted
read-only at `/workspace`; `.agentvault` (database, keys, audit log), state,
configuration, policies and credentials are hidden. `/work` is the only writable
scratch directory. Host D-Bus/Docker sockets are absent. Network is offline by
default; the allowlist path resolves destinations in the trusted controller and
installs an nftables output policy of `drop`.

See [docs/sandbox.md](docs/sandbox.md) for policy syntax, threat model and
limitations.

## MCP server

```bash
agentvault mcp --readonly
```

The server always runs as an **agent** principal. It exposes `agentvault_*` tools
for status, state verification, memory proposal/validation/commit/consumption,
workflow recording, replay and read-only approval listing. It never exposes:

- approval decisions;
- sandbox launching;
- shell, process or filesystem tools;
- arbitrary SQL.

`--readonly` disables every mutating operation: mutating calls fail with
`usage_error` before writing anything. Tool results are records, not permission
grants; a human decides approvals through the CLI.

## Commands

```text
agentvault init | status | doctor | demo | mcp
agentvault state show|verify|lock|unlock|sync|diff|history|rollback|export|import
                add-agent|add-constraint
agentvault memory propose|validate|commit|promote|revoke|rollback|show|history
                 list|consume|impact|needs-revalidation
agentvault tx list|show|reject|cancel
agentvault approvals list|show|approve|reject|revoke
agentvault audit verify|log|export|sign|head
agentvault workflow start|list|status|record|events|pause|resume|record-tool
agentvault replay run|timeline|compare|runs
agentvault graph show|tree|impact
agentvault sandbox doctor|plan|run|runs|identity show|identity ensure
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | validation failure |
| 2 | usage or configuration error |
| 3 | authorization required (an approval may be pending) |
| 4 | integrity failure |
| 5 | not found |
| 6 | conflict |
| 7 | approval invalid |
| 8 | workflow paused |
| 9 | sandbox unavailable or enforcement unverified |

## Documentation

- [Architecture](docs/architecture.md)
- [CLI reference](docs/cli.md)
- [Memory firewall](docs/memory.md)
- [Capability leases](docs/capabilities.md)
- [Sandbox and threat model](docs/sandbox.md)
- [MCP integration](docs/mcp.md)
- [Operations](docs/operations.md)
- [Continuous integration and delivery](docs/ci.md)
- [Verification report](docs/verification.md)
- [Specification](SPEC.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Limitations

- Secret/PII detection is best-effort. It is local, conservative and never logs
  matched values, but it cannot prove the absence of a secret.
- Offline evidence is recorded as `unverified_offline`. Only hash-backed or
  explicitly reviewed evidence can reach `VERIFIED`; a human decision produces
  `HUMAN_APPROVED`, not cryptographic truth.
- Capability leases are project-local application records; they do not replace
  OS isolation. Storage quotas are partial (`RLIMIT_FSIZE`/tmpfs), not a full
  per-directory filesystem quota.
- The sandbox's seccomp policy is a deny-list, not an exhaustive allow-list.
- The egress allow-list is IPv4-only. IPv6 is not available in that mode.
- systemd is detected but not used as a sandbox backend.
- GPU access and host D-Bus are not provided.
- A host root compromise is outside the threat model.
- The sandbox is not a substitute for a VM when running actively malicious
  multi-tenant code.

## License

Apache License 2.0. See [LICENSE](LICENSE).
