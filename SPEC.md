# AgentVault specification (protocol 1.0)

Status: implemented. This document describes observable behaviour; where the
implementation and this text disagree, the tests and code are authoritative and
the documentation must be fixed.

## 1. Canonical encoding and digests

All integrity values use one encoding:

- JSON with object keys sorted lexicographically;
- compact separators `(",", ":")`;
- UTF-8, no ASCII escaping (`ensure_ascii=False`);
- one trailing newline is **not** part of the hashed bytes.

A digest is `"sha256:" + hex(sha256(canonical_bytes(value)))`. The same helper is
used by state sealing, audit links, approval binding, plan sealing and replay
digests.

## 2. State document (`state.lock.json`)

The state document is JSON and includes:

- `protocol` and `protocol_version`;
- `project` identity and name;
- monotonically increasing `state_version`;
- `parent_state_hash` linking to the previous sealed document;
- `files`: tracked paths with `sha256`, `size`, `protected` and `tracked_at`;
- `verified_decisions`, `unverified_claims`, `evidence`, `constraints`,
  `agents`, `handoffs`, `pending_changes`, `approved_changes`;
- `budget` counters;
- `audit`: `head_hash` and `event_count` observed when this state version was
  sealed;
- optional `rollback` and `origin` records;
- `integrity`: `{algorithm: "sha256", digest: "sha256:<hex>"}`.

The integrity digest covers the document with `integrity` removed and is checked
on every load. Schema: [state.lock.schema.json](state.lock.schema.json).

### 2.1 Locking

`state lock` collects the requested files, hashes them, compares them with the
tracked set, and writes a new state version. If the caller is an agent and the
change touches a protected path, an approval is required. The approval binds:

- operation `state.lock`;
- the exact change list (path, change type, old/new hashes, protection flag);
- resource `project:<id>`;
- the current `state_version`.

The approval is consumed in the same transaction as the state commit. A failure
leaves no partial state.

### 2.2 Verification

`state verify` checks the sealed digest and schema. `--deep` additionally hashes
every tracked file. A changed working-tree file is an integrity failure (exit
code 4). The state document itself is not rewritten during verification.

### 2.3 Rollback, export and import

Rollback writes a **new** state version whose content is the requested historical
snapshot, with a `rollback` record. It does not silently rewrite working-tree
files. Export writes the sealed document; import validates the document and
records an `imported` origin. Protected operations require human approval when
configured.

## 3. Audit chain

Each audit event stores:

- a globally monotonic `seq` per database;
- timestamp, actor, event type, resource, outcome, optional transaction and
  workflow ids;
- payload, with secret-looking values redacted before storage;
- `prev_hash` (the previous event hash, or `null` for the first event);
- `hash = sha256(canonical({seq, ..., prev_hash}))`.

Events are append-only at the storage layer (SQLite triggers reject updates and
deletes). Verification recomputes every link and, when signatures are enabled,
checks Ed25519 signatures over the event hash.

A database trigger is defence in depth, not a substitute for protecting the
file: an attacker with write access to the database can drop the trigger. The
hash chain still exposes the edit unless the attacker rewrites every subsequent
link and any external anchor. For strong evidence, keep exports or signatures
outside the host.

## 4. Memory firewall

### 4.1 Trust levels

`UNTRUSTED → PENDING_VERIFICATION → HUMAN_APPROVED | VERIFIED`, plus
`REJECTED` and `REVOKED`.

- New committed memories start at `PENDING_VERIFICATION`.
- `consume` requires `VERIFIED` or `HUMAN_APPROVED`, no quarantine and no pending
  revalidation.
- `VERIFIED` requires hash-backed evidence that the verifier can check.
- Declared evidence (`human_statement`, unverified URL, offline notes) can
  support `HUMAN_APPROVED` but never `VERIFIED`.
- Agents may request promotion; they may not obtain `VERIFIED` without evidence,
  and cannot self-approve sensitive promotions.

### 4.2 Validation checks

Before commit, AgentVault records deterministic checks:

- schema and content hash consistency;
- secret/PII findings (quarantine or block according to policy);
- provenance (parents exist, are not revoked, parents are within limits);
- duplicate active content hash;
- conflicting active memory with the same subject;
- evidence presence and verification status.

Blocking checks prevent commit and promotion. The exact check results are stored
in the transaction and are re-evaluated during replay.

### 4.3 History and revocation

Every trust/content transition creates a memory version. Revocation records an
impact report (dependants, agents, decisions, files) and blocks further use.
Rollback creates a new version at `UNTRUSTED` and re-runs secret scanning; it
never resurrects a prior trusted status.

## 5. Transactions

A transaction moves through:

`proposed → validated → authorized (optional) → committed`

or `rejected | cancelled | failed | expired`.

Rules:

- the payload is canonicalised and digested;
- an identical active transaction is rejected (conflict);
- commit requires `validated` or `authorized`;
- an agent may only commit its own transaction;
- commit checks that the current state version still matches the version at
  proposal time; otherwise the transaction is stale and must be re-proposed;
- apply failures roll back the database transaction and leave a `failed` record.

## 6. Approvals

An approval binds:

- operation name;
- canonical parameter digest;
- resource identifier;
- resource version;
- requesting principal;
- risk classification and expiry.

Only a `human:*` principal may approve or reject. The requesting agent cannot
self-approve. Use consumes the approval exactly once and re-verifies the binding.
An approval for one parameter set or resource version cannot authorize another.

## 7. Monitoring and replay

Workflows record steps with an action key, outcome, usage, optional handoff and a
chain of agents. A workflow pauses on:

- repeated identical actions beyond the limit;
- an agent cycle in the handoff chain;
- handoff depth;
- retry/failure limits;
- elapsed-time, step, token or cost budget.

Resuming a paused workflow requires a human, or an approval bound to the
workflow and pause reason. Recorded replay re-checks recorded transaction
decisions and tool request/response digests. It never performs live calls.

## 8. Sandbox

### 8.1 Trust boundary

The controller is trusted and lives outside the sandbox. It builds the plan,
creates namespaces and cgroups, launches bubblewrap, applies a timeout, reads the
jail status and records the outcome. Untrusted code never runs in the controller.

### 8.2 Launch order

1. Validate the actor; agents are rejected.
2. Load the profile/policy and check unrestricted-network authorization.
3. Resolve the dedicated identity and refuse non-dedicated or root identities.
4. Probe capabilities; refuse if any required control is missing.
5. Build the plan: allow-listed mounts, Landlock rules, seccomp deny-list,
   rlimits, cgroup limits, network destinations, timeout.
6. Seal the plan digest and write the plan, jail modules and identity markers.
7. Prepare the network namespace (allowlist mode) and cgroup.
8. Launch bubblewrap with new namespaces and the allow-listed mounts.
9. `setpriv` drops UID/GID, clears groups/capabilities and sets
   `no_new_privs`.
10. The jail verifies identity with DAC markers, then applies rlimits, Landlock,
    seccomp and the network check.
11. The jail writes a status bound to the plan digest and only then executes the
    target.
12. The controller kills the process group on timeout, reads status, verifies all
    controls, cleans up, and appends an audit event plus a database run record.

Any failure before step 11 exits 125 and the target never runs. The launcher does
not retry with weaker isolation.

### 8.3 Filesystem policy

Inside the mount namespace:

- `/usr`, `/lib`, `/bin`, `/sbin` are read-only;
- a minimal `/etc` is bound file-by-file (`passwd`, `group`, `nsswitch.conf`,
  resolver files in networked modes, CA bundles); `/etc/shadow` is absent;
- `/proc`, `/dev`, private `/run`, private `/tmp`, `/var/tmp` and `/dev/shm`;
- `/work` is the only agent-writable directory;
- the project is read-only at `/workspace`;
- `.agentvault`, `state.lock.json`, `agentvault.toml`, `sandbox.toml`, keys,
  audit data, `.git`, `.ssh`, `.aws`, `.gnupg`, `.venv` and secret file patterns
  are masked;
- Landlock grants only the paths required by the plan; unknown paths are denied.

### 8.4 Network

- `offline`: a new network namespace with no interfaces except loopback.
- `allowlist`: veth pair, nftables output chain with `policy drop`, only resolved
  IPv4 `address:port/protocol` rules accepted. The controller resolves names;
  there is no DNS inside. A live denial probe must pass before the target starts.
- `unrestricted`: requires `allow_unrestricted = true` in the policy and
  `[sandbox] allow_unrestricted_network = true` plus an explicit CLI flag.

Cloud metadata and private/loopback destinations are refused unless explicitly
allowed. IPv6 is not supported in allowlist mode.

### 8.5 Resources

- `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`,
  `RLIMIT_FSIZE`, `RLIMIT_CORE`;
- cgroup v2 `memory.max`, `memory.swap.max=0`, `memory.oom.group=1`,
  `pids.max`, `cpu.max`;
- limits are read back; a limit that cannot be read back is not claimed;
- wall-clock timeout kills the process group;
- output is capped, and truncated output is reported.

### 8.6 Enforcement reporting

A run is `enforcement_verified` only when:

- the jail status exists and is bound to the run and plan digest;
- the DAC identity markers prove the drop;
- `CapEff` is zero (or a user-namespace mapping plus `no_new_privs` for the
  unprivileged `dev` path);
- Landlock and seccomp report enforced;
- the network namespace check passed;
- rlimits were applied;
- the jail did not exit with its refusal code 125.

The status file is writable by the target (it must be able to record failure),
but the target only starts after the jail has already written success. A target
therefore cannot manufacture enforcement that did not happen.

## 9. Persistence

SQLite (WAL mode) stores state versions, memories and versions, graph nodes and
edges, transactions, approvals, audit events and signatures, workflows, pauses,
tool events, replay runs and sandbox runs. The database lives in `.agentvault/`
with mode 0700 and is excluded from the sandbox.

## 10. Exit codes

0 success; 1 validation; 2 usage/config; 3 authorization; 4 integrity; 5 not
found; 6 conflict; 7 approval invalid; 8 workflow paused; 9 sandbox unavailable
or unverified. Sandbox processes that run and fail return 1, while a failure to
establish or verify the sandbox returns 9.
