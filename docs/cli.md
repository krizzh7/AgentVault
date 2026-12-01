# CLI reference

Every command accepts the global options below. `--json` returns a stable object
and suppresses human formatting; errors also become JSON with an `error` field.

| Option | Meaning |
| --- | --- |
| `--root PATH` | Project directory instead of the current directory |
| `--json` | Machine-readable output |
| `--actor PRINCIPAL` | `human:<name>`, `agent:<name>` or `system:<name>` |
| `--quiet` | Suppress non-essential output |
| `--no-color` | Disable ANSI colour (`NO_COLOR` is honoured too) |

The default actor is `human:$USER` for the CLI. The MCP server always uses an
`agent:` principal.

## Project

```bash
agentvault init [--name NAME] [--root PATH]
agentvault status
agentvault doctor [--deep] [--profile NAME] [--require-sandbox]
agentvault demo [--directory PATH] [--keep] [--json]
agentvault mcp [--readonly]
```

`doctor --require-sandbox` exits non-zero unless the real sandbox can be
established. `demo` is offline and makes no network calls.

## State

```bash
agentvault state show
agentvault state verify [--deep]
agentvault state lock --reason TEXT [--path PATH ...] [--approval ID]
agentvault state unlock --reason TEXT [--approval ID]
agentvault state sync [--reason TEXT]
agentvault state diff [--from N] [--to N]
agentvault state history
agentvault state rollback --to N --reason TEXT [--approval ID]
agentvault state export FILE [--force]
agentvault state import FILE --reason TEXT [--approval ID]
agentvault state add-agent --agent NAME --role ROLE
agentvault state add-constraint --text TEXT [--severity info|warn|error]
```

`state verify` checks the sealed document. `--deep` also hashes every tracked
file and fails with exit code 4 on a mismatch. Rollback writes a new version; it
does not overwrite working-tree files silently.

## Memory

```bash
agentvault memory propose --content TEXT | --file PATH
    [--subject TEXT] [--parent ID ...] [--workflow ID]
    [--source JSON] [--evidence JSON ...] [--evidence-url URL ...]
    [--evidence-declaration TEXT ...]
agentvault memory validate ID
agentvault memory commit ID
agentvault memory promote ID --to VERIFIED|HUMAN_APPROVED [--reason TEXT] [--approval ID]
agentvault memory revoke ID --reason TEXT
agentvault memory rollback ID --to N --reason TEXT
agentvault memory show ID
agentvault memory history ID
agentvault memory list [--trust LEVEL] [--subject TEXT]
    [--quarantined|--no-quarantined] [--needs-revalidation|--no-needs-revalidation]
agentvault memory consume ID [--decision TEXT] [--file PATH ...]
agentvault memory impact ID
agentvault memory needs-revalidation
```

`validate` reports deterministic checks. `commit` requires a validated
transaction and refuses stale state versions. `consume` requires `VERIFIED` or
`HUMAN_APPROVED` and is the only way an agent should obtain a memory for use.

## Transactions and approvals

```bash
agentvault tx list [--status STATUS] [--limit N]
agentvault tx show ID
agentvault tx reject ID --reason TEXT
agentvault tx cancel ID [--reason TEXT]

agentvault approvals list [--status STATUS] [--limit N]
agentvault approvals show ID
agentvault approvals approve ID [--reason TEXT]
agentvault approvals reject ID [--reason TEXT]
agentvault approvals revoke ID --reason TEXT
```

Only `human:*` actors may approve, reject or revoke. An agent that tries receives
exit code 3. An approval authorizes exactly the bound operation, parameter set,
resource and resource version, once.

## Audit

```bash
agentvault audit verify [--no-signatures]
agentvault audit log [--limit N] [--type TYPE] [--resource RES] [--workflow ID]
agentvault audit export FILE [--no-signatures]
agentvault audit sign [--key-id ID]
agentvault audit head
```

`audit verify` recomputes every hash link and, when keys exist, every Ed25519
signature. `audit sign` requires the `crypto` extra.

## Workflow and replay

```bash
agentvault workflow start [--id ID] [--name NAME] [--budget JSON]
agentvault workflow list [--status STATUS]
agentvault workflow status ID
agentvault workflow record ID --action TEXT [--key KEY] [--outcome success|failure|blocked]
    [--detail JSON] [--tokens N] [--cost N] [--retries N] [--handoff AGENT]
agentvault workflow events ID
agentvault workflow pause ID --reason TEXT
agentvault workflow resume ID [--approval ID]
agentvault workflow record-tool ID --tool NAME --request JSON --response JSON
    [--status STATUS] [--live]

agentvault replay run ID [--mode recorded]
agentvault replay timeline ID
agentvault replay compare LEFT RIGHT
agentvault replay runs [--workflow ID]
```

Replay never performs live calls. `workflow record-tool --live` records that a
real call happened; replay still uses the recorded request/response digests.

## Graph

```bash
agentvault graph show ID
agentvault graph tree ID [--depth N]
agentvault graph impact ID
```

## Sandbox

The sandbox is an administrator operation. `--actor agent:*` is rejected.

```bash
agentvault sandbox doctor [--profile NAME] [--policy FILE] [--identity NAME]
agentvault sandbox plan [--profile NAME] [--policy FILE]
    [--allow-unrestricted-network] -- COMMAND [ARG ...]
agentvault sandbox run [--profile NAME] [--policy FILE]
    [--allow-unrestricted-network] -- COMMAND [ARG ...]
agentvault sandbox runs [--limit N]
agentvault sandbox identity show [--name NAME]
agentvault sandbox identity ensure [--name NAME] [--uid UID]
```

The `--` separator is required before the command. `sandbox run --json` returns
the report including `enforcement_verified`, the control checks, cgroup statistics
and the captured output (capped by `max_output_bytes`).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | validation failure |
| 2 | usage or configuration error / no project |
| 3 | authorization required (approval may be pending) |
| 4 | integrity failure |
| 5 | not found |
| 6 | conflict |
| 7 | approval invalid |
| 8 | workflow paused |
| 9 | sandbox unavailable or enforcement unverified |

A sandboxed program that runs and fails keeps its own exit code in the report and
the CLI exits 1. A failure to establish or verify the sandbox itself exits 9.
