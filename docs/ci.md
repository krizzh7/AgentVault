# Continuous integration and delivery

The repository ships four GitHub Actions workflows and one reusable gate.

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | push to `main`, pull requests | Tests on Python 3.11/3.12 with a zero-dependency minimal install and with `[dev,crypto,mcp]`; CLI exit-code and JSON contracts; static/advisory checks; self-dogfooding gate |
| `.github/workflows/sandbox-linux.yml` | push to `main`, `workflow_dispatch`, PRs labelled `sandbox` | Real kernel sandbox tests on a capable Linux runner; fail-closed assertions when controls are absent |
| `.github/workflows/release.yml` | tags `v*` | Build sdist/wheel, `twine check`, wheel smoke test, `SHA256SUMS`, build provenance attestation, GitHub Release |
| `.github/workflows/ci-gate.yml` | `workflow_call` | Reusable pre-deploy gate: `state verify --deep`, `audit verify`, `mcp --readonly` |
| `examples/ci-gate.yml` | example caller | How a downstream repository calls the reusable gate |

## Minimal install versus full install

The matrix leg named `minimal` runs `pip install .` and proves with
`scripts/ci_contracts.py zero-deps` that the installed runtime set contains
only `agentvault`, `pip`, `setuptools` and `wheel`. Only *after* that proof is
pytest installed into the same virtual environment; the MCP tests skip
themselves via `pytest.importorskip("mcp")` because `mcp` is an optional extra.
The `full` leg installs `.[dev,crypto,mcp]` and runs every test.

`scripts/ci_contracts.py` is stdlib-only, so it works in both legs. It creates
a fresh temporary project for every check and asserts:

- exit codes **0** (success), **1** (validation), **2** (usage/configuration),
  **3** (authorization), **4** (integrity), **5** (not found), **6** (conflict),
  **7** (approval invalid), **8** (workflow paused), **9** (sandbox unavailable);
- every `--json` response is a JSON object, and every typed error includes
  `ok: false`, `error`, `exit_code` and `message`;
- `state verify --deep` and `audit verify` on a clean project, plus tamper
  detection;
- the offline three-agent demo and its check/metric contract.

The same helper drives the privileged sandbox assertions: doctor exit code
matches kernel readiness, an agent principal is rejected with exit 3, a missing
required control refuses to launch with exit 9 and runs no target process, and
a real run keeps `/workspace` read-only, `/work` writable, `.agentvault` hidden
and the network isolated.

## Privileged sandbox runner

Hosted `ubuntu-latest` runners do not provide the full kernel control set. The
workflow therefore detects readiness with `agentvault sandbox doctor --json`
and takes one of two paths:

- **Ready host** — runs `pytest -m security`, the fail-closed integration and
  sandbox CLI tests, and the filesystem/network probe.
- **Unready host** — asserts that doctor exits 9 and that the missing controls
  are reported; privileged tests are skipped, and the workflow still passes.

To enable the ready path, set the repository variable `AGENTVAULT_SANDBOX_RUNNER`
to a label for a self-hosted Linux runner (or VM runner) that runs as root and
provides bubblewrap, Landlock, seccomp, cgroup v2, nftables, `ip`, `setpriv`
and the dedicated `agentvault-agent` account (`agentvault sandbox identity
ensure`). PRs only run this workflow when labelled `sandbox`.

## Static checks baseline

The syntax gate (`compileall` and `ruff --select E9`) is blocking. Ruff's full
ruleset, Ruff S rules, mypy and pip-audit are currently **advisory**
(`continue-on-error: true`) because this revision has a pre-existing baseline.
At the time of writing: `ruff check .` reports 139 findings, `ruff check
--select S src` reports 30, and `mypy src/agentvault --ignore-missing-imports`
reports 34 errors. Make them blocking once that baseline is cleared. Ruff S
rules are used for secret hygiene so no external secret-scanning licence or
token is required; a `gitleaks` step can be swapped in if preferred.

## Downstream pre-deploy gate

Copy `examples/ci-gate.yml` into `.github/workflows/` of the consuming
repository, point `project-path` at the directory containing the sealed state
document, and pin `agentvault-ref` to a tag or commit SHA. The gate installs
AgentVault with the `crypto` and `mcp` extras, verifies state and audit, and
starts the MCP server in read-only mode with stdin closed so the check
terminates. Inside this repository the gate is called with
`use-local-checkout: true`, which installs the checked-out source instead of a
remote ref.

## Run the same checks locally

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev,crypto,mcp]'
pytest -q
python scripts/ci_contracts.py exit-codes
python scripts/ci_contracts.py integrity
python scripts/ci_contracts.py demo
python scripts/ci_contracts.py doctor
python scripts/ci_contracts.py sandbox-fail-closed
python scripts/ci_contracts.py sandbox-agent-gate
# On a privileged Linux host with full controls:
python scripts/ci_contracts.py sandbox-probe
```
