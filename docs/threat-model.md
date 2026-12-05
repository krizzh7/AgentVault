# AgentVault Threat Model

This document describes the security threats AgentVault addresses, the trust boundaries it establishes, and the residual risks it accepts. It is intended for security reviewers, auditors, and operators deploying AgentVault in production.

## 1. Scope

AgentVault is a "trust and state management layer for autonomous AI agents." It sits between autonomous agents and the systems they act upon, mediating memory writes, state changes, secret/PII exposure, and agent execution.

**In scope:**
- Ingesting and validating agent-proposed memories (with trust classification)
- Locking and versioning state with hash chaining
- Two-phase commit for state/memory transitions
- Cryptographic audit logging
- Sandboxed agent execution (bubblewrap / unshare / systemd-run, fail-closed)
- Secret and PII scanning, redaction, and quarantine
- Human approval gates for sensitive operations
- Dependency graph tracking for revocation impact analysis
- Loop detection during agent execution
- Safe workflow replay without external re-execution

**Out of scope:**
- The LLM models or inference providers themselves
- Host operating system kernel security
- Physical access to the host
- Compromise of agent code running outside the sandbox

## 2. Assets

| Asset | Sensitivity | Protection Goal |
|-------|-------------|-----------------|
| `state.lock.json` (canonical state document) | High | Integrity, versioning, tamper evidence |
| Memory records (agent-proposed content) | Medium | Trust classification, conflict detection, revocation |
| Audit log (`audit.log` / audit DB) | High | Append-only, hash-chained, tamper-evident |
| Project secrets / API keys / PII | High | Quarantine, redaction, never exfiltrated |
| State database (SQLite) | High | Integrity, access control |
| Approval records | High | Human-only authorization, non-repudiation |

## 3. Trust Boundaries

### Boundary A: Agent → AgentVault
Agents are **untrusted**. An agent cannot:
- Self-promote its own untrusted memory to VERIFIED
- Lock state without approval
- Commit transactions without prior authorization
- Bypass secret/PII scanning

### Boundary B: Memory → Trusted Memory
Only verified, non-conflicting memories may be consumed by agents for decisions. Unverified claims remain quarantined.

### Boundary C: State Lock
State transitions require human approval. The lock prevents concurrent modification and silent rewrites.

### Boundary D: Sandbox
Agent processes run isolated from network, host filesystem, and devices. Fail-closed: if sandbox tooling is unavailable, execution is refused.

### Boundary E: Capability leases
Agents receive controller-issued leases that name allowed operations, resource
limits, budgets and expiry. Verification is application-enforced and fail-closed;
OS controls (cgroups, Landlock, seccomp, namespaces, rlimits) enforce the
sandbox runtime. Revocation terminates registered runs.

## 4. Threats and Mitigations

| # | Threat | Actor | Impact | Mitigation |
|---|--------|-------|--------|------------|
| T1 | **Memory poisoning** — agent injects false or malicious claims into shared memory | Malicious / compromised agent | Agents act on false information; cascading incorrect decisions | Memory firewall: all proposals start UNTRUSTED; validation pipeline; trust classification; agents cannot self-promote |
| T2 | **Credential exfiltration** — agent logs or transmits API keys, passwords, PII | Compromised agent | Secret leakage, account takeover | SecretScanner / outbound inspection; redaction; quarantine of secret-bearing memories; outbound content inspection hook |
| T3 | **Unauthorized state change** — agent locks/modifies state without approval | Compromised agent | State corruption, unauthorized deployment | `unlock_state()` requires `ApprovalManager` and a consumed human approval; `lock_state` requires validation of current hash |
| T4 | **Audit log tampering** — attacker rewrites history to hide actions | Privileged attacker / compromised agent | Non-repudiation loss | SHA-256 hash-chained append-only log; `verify_integrity()` detects any rewrite |
| T5 | **Replay attack** — recorded workflow replay re-executes external operations | Attacker with access to replay records | Repeated side effects (deploys, deletions) | Safe replay mode: recorded results only, no external re-execution |
| T6 | **Agent loop** — infinite retry/circular handoff | Compromised / misconfigured agent | Resource exhaustion, runaway automation | AgentMonitor: repeated tool calls, circular handoffs, excessive retries, duration thresholds; workflow pause |
| T7 | **Revocation blast radius** — revoking one memory leaves dependent decisions trusted | Human operator | Downstream decisions based on revoked memory | Dependency graph tracking agent→memory→decision→file; impact reports on revocation |
| T8 | **Sandbox escape** — agent breaks out of isolation | Compromised agent | Host compromise | Fail-closed sandbox launch; bubblewrap / unshare / systemd-run; resource limits; namespace unsharing; landlock/seccomp/cgroup where available |
| T9 | **Hash chain collision / tamper** — state hash does not match content | Attacker | Integrity failure | `hash_state()` canonical SHA-256; `verify_state()` recomputes and compares |
| T10 | **Approval bypass** — agent approves its own sensitive operation | Compromised agent | Unauthorized state unlock | `authorize()` rejects self-approval; `commit()` rejects self-approval; human-only approval gates |

## 5. Trust Levels

Memory records progress through these levels. Agents **cannot** self-promote:

```
UNTRUSTED → PENDING_VERIFICATION → VERIFIED → HUMAN_APPROVED
                            ↓                          ↓
                        REJECTED                 REVOKED
```

- **UNTRUSTED**: initial state for all proposals; not consumable for decisions
- **PENDING_VERIFICATION**: passed schema/provenance/evidence checks; awaiting trust decision
- **VERIFIED**: validated; not yet human-approved
- **HUMAN_APPROVED**: human has explicitly approved; consumable
- **REJECTED**: validation failed; not consumable
- **REVOKED**: previously trusted but revoked; triggers dependency impact analysis

## 6. Residual Risks

| Risk | Acceptance / Notes |
|------|-------------------|
| Kernel compromise | Out of scope; host kernel must be trusted |
| Physical host access | Out of scope |
| Compromise of agent code outside sandbox | Agents must run through AgentVault's sandbox path |
| Side-channel attacks within sandbox | Not mitigated; sandbox isolates, not obscures |
| Human approval social engineering | Mitigated by requiring exact approval binding to operation parameters |

## 7. Security Boundaries Summary

- **State locking**: prevents concurrent modification; hash-chained versions
- **Memory validation**: schema, provenance, evidence, conflict checks
- **Approval gates**: human authorization required for state unlock and sensitive operations
- **Sandboxing**: fail-closed process isolation
- **Audit logging**: tamper-evident hash chain
- **Secret/PII quarantine**: outbound inspection and redaction
