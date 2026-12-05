# Capability Leases

Capability leases are the authorization boundary for agent work. A lease is a
controller-issued record that names an agent, the operations it may perform,
resource limits, an expiry time and a tool-call budget.

## Security properties

- **Fail closed.** Missing, expired, revoked, exhausted or out-of-scope leases
  are denied.
- **Human/system issuance only.** Agents cannot issue, widen or revoke leases.
- **Delegation is attenuated.** A child lease cannot add operations, widen
  filesystem/network scope, exceed parent resource limits or remaining tool
  budget, extend expiry, or exceed `capabilities.max_delegation_depth`.
- **Atomic budgets.** Tool-call consumption is transactional and charges the
  lease and every ancestor lease.
- **Revocation is live.** Revoking a lease marks it revoked, cascades to child
  leases, and terminates registered sandbox runs through `cgroup.kill` (with
  SIGKILL fallback).

## Commands

```bash
# register an agent identity
agentvault agent register planner --owner human:alice

# issue a lease
agentvault capability issue --agent planner \
  --operations sandbox.run,tool.call \
  --memory-mb 256 --cpu-seconds 30 --timeout-seconds 30 \
  --storage-mb 64 --tool-budget 100 --ttl-minutes 30

# delegate a narrower lease
agentvault capability delegate <parent-id> --agent worker \
  --operations tool.call --tool-budget 10 --ttl-minutes 5

# verify / consume / revoke
agentvault capability verify <lease-id> --operation sandbox.run
agentvault capability consume <lease-id> --operation tool.call
agentvault capability revoke <lease-id> --reason "incident"

# run sandbox under a lease
agentvault sandbox run --lease <lease-id> --profile strict -- python3 -I script.py

# emergency controls (human only)
agentvault emergency lockdown --reason "suspected compromise"
agentvault emergency status
agentvault emergency kill --agent planner --reason "containment"
agentvault emergency unlock
```

## Enforcement labels

| Control | Enforcement |
|---|---|
| Lease scope, expiry, delegation, budget | Application-enforced (SQLite transaction) |
| Lease-to-sandbox resource tightening | Application-enforced before launch |
| CPU/memory/PIDs/timeout/file size | OS-enforced (cgroup v2 + rlimits) |
| Filesystem/network confinement | OS-enforced (Landlock/seccomp/namespaces/nftables) |
| Per-directory storage quota | **Partial**: `file_size_mb` + private tmpfs; not a kernel directory quota |
| Agent identity | Application identity (`agent:name`) plus optional OS identity fields; sandbox execution uses a dedicated Unix account |

## Limitations

- Leases are project-local records; they are not a distributed capability token.
- The CLI trusts the local OS user boundary. Run the controller as a dedicated
  trusted account; do not expose controller commands to untrusted agents.
- Storage quota is not a complete per-directory filesystem quota unless the host
  provides one externally.
- Network allowlists are IPv4-only in the sandbox backend.
