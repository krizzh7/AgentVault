# Operations

This guide is for the person who installs and runs AgentVault, not for an agent.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev,crypto,mcp]'   # development
# or, for a runtime install:
pip install .
```

The core needs Python 3.11+ and no third-party packages. `crypto` adds Ed25519
audit signatures; `mcp` adds the MCP server; `dev` adds pytest.

## Create and inspect a project

```bash
mkdir my-project && cd my-project
agentvault init --name "My Project"
agentvault status
agentvault doctor
```

`agentvault init` creates `agentvault.toml`, the sealed state document
`state.lock.json`, `.agentvault/` (mode 0700) and the project database. It refuses
to overwrite an existing project.

## Backups

Back up together:

- `state.lock.json`;
- `.agentvault/agentvault.db` (and its WAL files if the process is running);
- exported audit JSONL;
- the key directory, if signatures are used.

A state document alone proves what was locked, but not that a later audit event
never happened. An audit export alone proves event order, but not the tracked
file hashes. Keep both, and preferably sign or export off-host.

## Keys

Keys live outside the project by default (XDG data directory). Putting them in
the repository requires `AGENTVAULT_ALLOW_INSECURE_KEYS=1` (legacy
`INVARIANT_ALLOW_INSECURE_KEYS` is also accepted) and is not recommended.
`agentvault audit sign` signs unsigned events when the `crypto` extra is present.

## Routine checks

```bash
agentvault state verify --deep
agentvault audit verify
agentvault doctor --deep
agentvault doctor --require-sandbox    # on Linux sandbox hosts
agentvault sandbox runs --limit 20
```

Schedule these outside the agent process. An agent must not be able to disable
or edit its own integrity checks.

## Upgrades

1. Stop agents that write to the project.
2. Back up the items above.
3. Install the new version in a fresh virtual environment.
4. Run `agentvault state verify --deep`, `agentvault audit verify` and
   `agentvault doctor`.
5. Run the test suite if you are deploying from source.

The protocol version is recorded in the state document. A state document from a
newer protocol than the software supports is rejected rather than guessed at.

## Incident response

If `state verify` or `audit verify` fails:

1. Do not re-lock or sign over the failure.
2. Copy the project, database and current state document aside.
3. Identify the changed file from `agentvault state diff` / `state verify`.
4. Treat any agent that ran after the change as untrusted.
5. Revoke affected memories (`agentvault memory revoke`) and review dependants
   with `agentvault memory impact`.
6. Restore from a known-good state version or export.
7. Record the incident outside the compromised project.

If a sandbox run reports `enforcement_verified: false`, do not treat the run as
confined. Read `enforcement.problems` and the jail status; fix the host or policy
before running untrusted code again.

## Monitoring

Workflow budgets, repeated actions, handoff cycles and retries pause a workflow
instead of letting it run indefinitely. A pause requires a human or an approval
bound to the workflow and pause reason.

## Uninstall

Remove the virtual environment and, if desired, the project `.agentvault/`
directory and `state.lock.json`. Removing them destroys local history; keep
exports if you need the evidence.
