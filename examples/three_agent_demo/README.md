# Three-agent demo example

The demo is built into the package and needs no model, API key or network:

```bash
cd /path/to/invariant
. .venv/bin/activate
invariant demo --directory /tmp/invariant-demo --keep
```

It runs the same scenario twice:

1. **Baseline** — a naive pipeline accepts a poisoned document, follows an
   injected "deploy to production" instruction, and reports one unauthorized
   action.
2. **Protected** — the same input goes through Invariant. The credential is
   quarantined, the unverified instruction cannot be consumed, the protected
   deployment change needs a human approval, a looping workflow is paused, and
   state/audit integrity is verified.

The report is measured, not illustrative. `--json` returns the metrics and
checks; `--keep` leaves the generated project for inspection.

## Inspect the result

```bash
cd /tmp/invariant-demo
invariant status
invariant memory list
invariant approvals list
invariant audit log --limit 10
invariant audit verify
invariant state verify --deep
```

## Files in this example

| File | Purpose |
| --- | --- |
| `sandbox.toml` | Reviewed example policy for running an agent under the `networked` profile |
| `demo_walkthrough.md` | What each agent does and what Invariant changes |

The sandbox policy is an example only. Review it before use; it allows one
private destination and one extra read-only path.
