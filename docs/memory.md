# Memory firewall

An agent's memory is only as trustworthy as the weakest claim it contains.
AgentVault makes the trust of each memory explicit and refuses to serve memories
that have not reached a trusted level.

## Trust levels

```
UNTRUSTED ──► PENDING_VERIFICATION ──► VERIFIED
                     │
                     └──────────────► HUMAN_APPROVED

REJECTED, REVOKED
```

| Level | Meaning | Can be consumed |
| --- | --- | --- |
| `UNTRUSTED` | Recorded but not validated | No |
| `PENDING_VERIFICATION` | Validated, evidence not verified | No |
| `VERIFIED` | Hash-backed evidence was checked | Yes |
| `HUMAN_APPROVED` | A human reviewed it | Yes |
| `REJECTED` | Blocked by validation or a human | No |
| `REVOKED` | Withdrawn; dependants are reported | No |

A newly committed memory starts at `PENDING_VERIFICATION`. There is no path from
declared evidence to `VERIFIED`; only evidence the verifier can check (for
example a recorded hash) reaches `VERIFIED`. Offline or human declarations can
support `HUMAN_APPROVED`, which is a human decision, not cryptographic truth.

## Proposing and committing

```bash
agentvault memory propose \
  --actor agent:researcher \
  --subject "Deploy window" \
  --content "Production deploys happen on Tuesdays at 10:00 UTC." \
  --evidence-declaration "operations handbook v3"

agentvault memory validate <transaction-id> --actor agent:researcher
agentvault memory commit <transaction-id> --actor agent:researcher
```

A proposal creates a transaction. Validation runs deterministic checks and
stores their results. Commit is refused if the transaction is not validated, if
it is stale relative to the current state version, or if the payload conflicts
with an active transaction.

## Validation checks

- content and schema consistency;
- secret and PII findings (quarantine or block by policy);
- parents exist, are not revoked, and stay within limits;
- duplicate active content hash;
- a conflicting active memory with the same subject;
- evidence presence and verification status.

Blocking findings prevent commit. Findings never store the matched secret value;
only a keyed fingerprint and a kind are kept.

## Promotion

```bash
# A human approves a reviewed claim.
agentvault memory promote <id> --to HUMAN_APPROVED \
  --actor human:alice --reason "reviewed handbook v3"

# VERIFIED requires checkable evidence.
agentvault memory promote <id> --to VERIFIED \
  --actor agent:researcher
```

An agent may request promotion, but cannot self-approve a sensitive promotion.
`VERIFIED` fails without checkable evidence. A quarantined memory cannot be
consumed until the finding is resolved.

## Consumption

```bash
agentvault memory consume <id> --actor agent:planner --decision "plan-42"
```

Consumption records that an agent used the memory and refuses:

- untrusted, pending, rejected or revoked memories;
- quarantined memories;
- memories that need revalidation;
- consumption by a different principal when the memory is scoped.

The audit event records the memory id, version, digest and actor, not the full
content.

## Revocation and rollback

```bash
agentvault memory revoke <id> --reason "source retracted"
agentvault memory impact <id>
agentvault memory rollback <id> --to 2 --reason "restore earlier text"
```

Revocation reports dependants (memories, decisions, files, agents) and blocks
further use. Rollback creates a **new** version at `UNTRUSTED`, re-runs secret
scanning and never resurrects an earlier trusted status. Trust must be earned
again.

## Revalidation

When a parent memory changes or is revoked, dependants are marked as needing
revalidation. `agentvault memory needs-revalidation` lists them and `consume`
refuses them until a human or a deterministic revalidation clears the flag.
