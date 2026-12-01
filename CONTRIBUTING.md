# Contributing

## Development setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev,crypto,mcp]'
python -m compileall -q src
pytest
```

The core package must keep zero required runtime dependencies. Optional
integrations are imported lazily:

- `cryptography` only for Ed25519 signatures;
- `mcp` only for the MCP server.

## Tests

The suite is organised as:

- `tests/test_*.py`: state, memory, approvals, transactions, monitoring, replay;
- `tests/security/`: real Linux sandbox enforcement and resource limits;
- `tests/e2e/`: CLI, demo and MCP.

Sandbox tests are **not mocked**. They launch real processes through the
launcher and prove what the process can actually do. They are skipped only when
the host lacks the required kernel controls (and report why).

Run everything:

```bash
pytest
```

Run only the sandbox proof (as root on Linux):

```bash
pytest tests/security -v
```

Never claim a control is enforced unless a test demonstrates it on a real
kernel. If a control cannot be tested on the current host, document the
limitation and keep the test skipped rather than weakening the assertion.

## Style

- Python 3.11+ syntax, `from __future__ import annotations`.
- Standard library first; keep modules small and explicit.
- Canonical JSON and `sha256:` digests for anything integrity-related.
- Fail closed on configuration, authorization, integrity and sandbox errors.
- No silent fallback from a stronger isolation mode to a weaker one.
- Document security-relevant behaviour in `SPEC.md` and `docs/`.

## Adding a sandbox policy option

1. Add strict validation in `load_policy`; reject unknown keys.
2. Include the option in the plan and in the plan digest.
3. Enforce it before the target executes.
4. Add a real enforcement test.
5. Update `docs/sandbox.md` and the limitations list if applicable.

## Commits

Keep changes focused. Include tests and documentation with behaviour changes.
Do not include generated databases, keys, `.agentvault` directories or demo
output.
