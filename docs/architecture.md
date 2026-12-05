# Architecture

AgentVault is a local-first integrity layer with four independent mechanisms that
share one storage and audit model:

```
                     human operator / trusted controller
                                   │
        ┌──────────────────────────┼──────────────────────────┐
        │                          │                          │
   state engine             memory firewall            sandbox launcher
   (hash-sealed doc)        (trust + provenance)       (kernel controls)
        │                          │                          │
        └──────────────┬───────────┴──────────────┬───────────┘
                       │                          │
                 SQLite history              audit hash chain
                 (.agentvault/)               (append-only)
```

Agent content is never trusted because it arrived through a model, a document or
another agent. It is recorded with provenance and a trust level, and privileged
transitions require a human decision.

## Packages

| Package | Responsibility |
| --- | --- |
| `agentvault.state` | Sealed state document, file tracking, versions, rollback, import/export |
| `agentvault.memory` | Memory records, versions, validation, trust promotion, revocation, impact |
| `agentvault.transactions` | Two-phase proposal/commit with staleness and conflict checks |
| `agentvault.approvals` | Human-only approvals bound to operation, parameters, resource and version |
| `agentvault.audit` | Append-only SHA-256 hash chain and optional Ed25519 signatures |
| `agentvault.monitoring` | Workflow steps, budgets, loops, handoff cycles and pauses |
| `agentvault.replay` | Recorded-only replay and comparison |
| `agentvault.graph` | Dependency/impact graph over memories, files, decisions and agents |
| `agentvault.sandbox` | Policy, plan, bubblewrap, Landlock, seccomp, cgroups, network, jail |
| `agentvault.capabilities` | Agent identities, capability leases, delegation, budgets, revocation, lockdown |
| `agentvault.integrations` | MCP server exposing agent-safe tools |
| `agentvault.demo` | Offline three-agent comparison |

## Data flow for a sensitive operation

1. An agent proposes an operation (for example `state.lock` on a protected file).
2. The engine canonicalises the parameters and computes their digest.
3. If the actor is an agent and the operation is protected, an approval record is
   created. The approval binds operation, parameter digest, resource identifier
   and the current resource version.
4. The agent receives exit code 3 and the approval id. It cannot approve it.
5. A human runs `agentvault approvals approve <id> --actor human:alice`.
6. The agent retries with `--approval <id>`.
7. The engine re-verifies the binding, checks that the resource version is
   unchanged, consumes the approval exactly once and performs the change in one
   database transaction.
8. A state version and audit event are written; both are integrity protected.

Nothing in this flow requires a model. A model is one possible caller.

## Canonical encoding

All integrity values use canonical JSON: sorted keys, compact separators, UTF-8
without ASCII escaping, and `sha256:` prefixed hex digests. See
[SPEC.md](../SPEC.md#1-canonical-encoding-and-digests).

## Storage

SQLite runs in WAL mode inside `.agentvault/`. The directory is mode `0700` and is
excluded from the sandbox. Tables cover state versions, memories and versions,
graph nodes/edges, transactions, approvals, audit events and signatures,
workflows, pauses, tool events, replay runs and sandbox runs.

The database is history, not the source of truth for integrity. State integrity
is carried by the sealed document; audit integrity is carried by the hash chain.
Deleting the database removes evidence of events, which is why exports and
optional signatures are recommended for strong non-repudiation.

## Trust boundaries

- **Trusted:** the controller process, the kernel, the administrator, the
  project configuration and policy files, the operator's approval decision.
- **Untrusted:** agent processes, model output, documents, URLs, memory content,
  tool responses, and anything the sandbox runs.
- **The sandbox is a boundary around the untrusted process**, not around the
  controller. The controller builds and seals the plan before the process starts.

## Failure model

- Configuration, authorization, integrity and sandbox failures are typed and map
  to stable exit codes.
- The sandbox never retries with a weaker policy.
- A bad plan digest, a missing jail status or a failed control makes
  `enforcement_verified` false.
- A failed database write during an operation rolls back the operation.

## Extension points

- `agentvault.toml` for project settings and resource defaults.
- `sandbox.toml` for a reviewed sandbox policy.
- Optional extras: `crypto` for signatures, `mcp` for the MCP server.
- The CLI is the reference client; the MCP server is a restricted view of the
  same engine.
