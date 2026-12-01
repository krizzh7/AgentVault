# MCP integration

The MCP server exposes AgentVault to an agent runtime over stdio. It is a
restricted view of the engine, not a control plane.

```bash
agentvault mcp                 # agent tools
agentvault mcp --readonly      # mutating operations disabled
```

The server always runs as one fixed `agent:*` principal. It refuses to start with
a `human:` or `system:` actor. This is deliberate: an agent calling through MCP
gets exactly the permissions of an agent, including the approval requirement for
protected operations.

## Tools

| Tool | Mutates | Purpose |
| --- | --- | --- |
| `agentvault_status` | no | Project, state and audit status |
| `agentvault_state_verify` | no | Verify state integrity |
| `agentvault_state_lock` | yes | Lock state; protected changes require approval |
| `agentvault_memory_list` | no | List memories with filters |
| `agentvault_memory_history` | no | Version history |
| `agentvault_memory_impact` | no | Dependency/impact report |
| `agentvault_memory_propose` | yes | Create a proposal transaction |
| `agentvault_memory_validate` | yes | Validate a transaction |
| `agentvault_memory_commit` | yes | Commit a validated transaction |
| `agentvault_memory_promote` | yes | Request promotion (human approval may still be required) |
| `agentvault_memory_consume` | yes | Record trusted use |
| `agentvault_transaction_show` | no | Transaction status and validation checks |
| `agentvault_approvals_list` | no | Read-only approval listing |
| `agentvault_audit_verify` | no | Verify the audit hash chain |
| `agentvault_workflow_start` | yes | Start a monitored workflow |
| `agentvault_workflow_record` | yes | Record a workflow step |
| `agentvault_workflow_status` | no | Workflow state and pause reasons |
| `agentvault_replay_run` | yes | Replay recorded events (records a replay run) |
| `agentvault_graph_tree` | no | Dependency tree |

With `--readonly`, mutating tools remain visible but every call fails with
`usage_error` before writing anything. Read-only tools continue to work. This
keeps the tool list stable while making the mode fail closed.

## Tools that do not exist

The server exposes **no** tool for:

- approving or rejecting an approval;
- launching, planning or configuring the sandbox;
- running a shell or arbitrary process;
- reading or writing arbitrary files;
- executing SQL;
- changing policy or configuration.

An agent cannot escalate by calling MCP. A human decides approvals with the CLI:

```bash
agentvault approvals list
agentvault approvals show apr_...
agentvault approvals approve apr_... --actor human:alice --reason "reviewed"
```

Tool results are records, not permission grants. A successful
`agentvault_memory_propose` does not mean the memory is trusted.

## Connecting a client

Point the client at the installed console script and pass the project root:

```json
{
  "mcpServers": {
    "agentvault": {
      "command": "agentvault",
      "args": ["mcp", "--readonly", "--root", "/path/to/project"]
    }
  }
}
```

The exact configuration shape depends on the client. Start with `--readonly`
until you have reviewed what the agent should be able to change.

## Failure behaviour

Every tool returns a JSON object with `ok`. Expected failures include an `error`
code, a message and, when relevant, the approval id. The server does not crash on
a domain error and does not expose stack traces or secrets.

Requires the `mcp` extra: `pip install -e '.[mcp]'`.
