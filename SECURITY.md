# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Send a private report
to the maintainers with:

- affected version or commit;
- a minimal reproduction (command, policy and kernel where relevant);
- the impact you believe is possible;
- whether the issue is in the integrity model, the approval gate, the sandbox or
  a dependency.

Please allow reasonable time for a fix and coordinated disclosure.

## Threat model

AgentVault is designed for a **trusted controller** supervising **untrusted agent
content and agent processes** on a single Linux host.

In scope:

- an agent process trying to read host credentials, the project database, keys,
  audit data or protected configuration;
- an agent process trying to write outside its scratch directory;
- an agent process trying to create or join namespaces, mount filesystems, use
  ptrace, load BPF, use kernel keyrings or io_uring;
- an agent process trying to reach the network when the profile is offline;
- a poisoned or unverified claim reaching a downstream agent;
- an agent trying to change protected state or approve its own operation;
- an agent trying to loop, cycle or exceed a budget;
- edits to the state file, tracked files or audit events;
- replay diverging from recorded tool responses.

Out of scope:

- a compromised host root, kernel or hypervisor;
- a compromised controller process;
- physical access;
- side channels (timing, power, speculative execution);
- malicious code that the operator explicitly allow-lists as an executable;
- an allow-listed network destination behaving maliciously;
- denial of service against the host by a principal that can already create
  processes outside the sandbox.

## Sandbox limitations

Read these before relying on the sandbox:

- Seccomp is a deny-list of dangerous syscalls, not an exhaustive allow-list.
  New syscalls are allowed unless added to the policy.
- Landlock restricts filesystem access for the process and its descendants. It
  does not revoke descriptors the controller already opened.
- The egress allow-list is IPv4-only; IPv6 is unavailable in that mode.
- There is no per-directory disk quota. `RLIMIT_FSIZE` and private tmpfs
  directories are used instead.
- systemd is detected but not used as a sandbox backend.
- Host D-Bus, Docker sockets, GPU devices and kernel keyrings are not provided.
- Unrestricted network mode is explicitly not isolated.
- The sandbox is not a substitute for a VM when running actively malicious
  multi-tenant code.

## Fail-closed rules

- A missing required capability prevents launch. There is no weaker fallback.
- An unverified plan digest prevents jail execution.
- A failed identity, Landlock, seccomp, rlimit, cgroup or network check prevents
  execution.
- Agents cannot invoke the launcher, approve operations, or call sandbox tools
  through MCP.
- Approval decisions are human-only and bound to the exact operation,
  parameters, resource and resource version.

## Secrets

- Secret/PII scanning is local and best-effort. Matched values are not stored in
  findings or logs; only keyed fingerprints and kinds are kept.
- Redaction is irreversible in stored memory content.
- Avoid placing credentials in agent prompts or memory. AgentVault is a safety
  net, not a guarantee.
- Private keys live outside the repository by default. Storing them inside a
  project requires `AGENTVAULT_ALLOW_INSECURE_KEYS=1` (legacy
  `INVARIANT_ALLOW_INSECURE_KEYS` is also accepted) and is not recommended.

## Recommended deployment

1. Run the controller as a dedicated administrator account, not as the agent
   identity.
2. Keep `.agentvault` and key directories readable only by that account.
3. Run `agentvault sandbox doctor --require-sandbox` before deployment.
4. Use the `strict` or `networked` profile with the dedicated identity.
5. Export or sign audit evidence to a separate system for strong non-repudiation.
6. Treat `HUMAN_APPROVED` as a human decision, not cryptographic truth.
7. Review `sandbox.toml` changes like code.
