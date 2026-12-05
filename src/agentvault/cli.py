"""Command-line interface for AgentVault.

The CLI is the human/administrator surface. Agents interact through the Python
API or MCP, never through shell commands: in particular, the sandbox launcher
is only reachable here and rejects agent principals.

All commands support ``--json`` for scripted use. Exit codes are stable and
documented in :mod:`agentvault.errors`.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import textwrap
from pathlib import Path
from typing import Any, Callable

from . import PROJECT_NAME, TAGLINE, __version__
from .errors import (
    ConfigError,
    AgentVaultError,
    SandboxUnavailable,
    UsageError,
    ValidationError,
)
from .util.env import env_flag, env_value
from .util.ids import human_actor, validate_actor

# ---------------------------------------------------------------------------
# argparse plumbing
# ---------------------------------------------------------------------------

COMMON = argparse.ArgumentParser(add_help=False)
COMMON.add_argument("--root", default=argparse.SUPPRESS, help="Project directory (default: cwd).")
COMMON.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Machine-readable output.")
COMMON.add_argument("--actor", default=argparse.SUPPRESS, help="Principal, e.g. human:alice or agent:planner.")
COMMON.add_argument("--quiet", action="store_true", default=argparse.SUPPRESS, help="Suppress non-essential output.")
COMMON.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="Disable ANSI colour.")


def _add_common(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument("--root", default=argparse.SUPPRESS, help="Project directory (default: cwd).")
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Machine-readable output.")
    parser.add_argument("--actor", default=argparse.SUPPRESS, help="Principal, e.g. human:alice or agent:planner.")
    parser.add_argument("--quiet", action="store_true", default=argparse.SUPPRESS, help="Suppress non-essential output.")
    parser.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="Disable ANSI colour.")
    return parser


class Context:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.json = bool(getattr(args, "json", False))
        self.quiet = bool(getattr(args, "quiet", False))
        self.root = Path(
            getattr(args, "root", None) or env_value("ROOT") or os.getcwd()
        )
        actor = getattr(args, "actor", None) or env_value("ACTOR")
        if not actor:
            actor = human_actor(os.environ.get("USER") or os.environ.get("LOGNAME") or "operator")
        validate_actor(actor)
        self.actor = actor
        self._config = None
        self._db = None
        self._audit = None
        self._approvals = None
        self._state = None
        self._transactions = None
        self._memory = None
        self._monitor = None
        self._replay = None
        self._graph = None
        self._capabilities = None

    # -- lazy wiring ------------------------------------------------------
    def _open(self) -> None:
        if self._config is not None:
            return
        from .state.project import open_project

        self._config, self._db, self._audit, self._approvals, self._state = open_project(self.root)

    @property
    def config(self):
        self._open()
        return self._config

    @property
    def db(self):
        self._open()
        return self._db

    @property
    def audit(self):
        self._open()
        return self._audit

    @property
    def approvals(self):
        self._open()
        return self._approvals

    @property
    def state(self):
        self._open()
        return self._state

    @property
    def transactions(self):
        from .transactions.manager import TransactionEngine

        self._open()
        if self._transactions is None:
            self._transactions = TransactionEngine(self._config, self._db, self._audit)
        return self._transactions

    @property
    def memory(self):
        from .memory.manager import MemoryManager

        self._open()
        if self._memory is None:
            self._memory = MemoryManager(
                self._config, self._db, self._audit, self._approvals, self.transactions
            )
        return self._memory

    @property
    def monitor(self):
        from .monitoring.manager import Monitor

        self._open()
        if self._monitor is None:
            self._monitor = Monitor(self._config, self._db, self._audit, self._approvals)
        return self._monitor

    @property
    def replay(self):
        from .replay.engine import ReplayEngine

        self._open()
        if self._replay is None:
            self._replay = ReplayEngine(
                self._config, self._db, self._audit, self._state, self.memory
            )
        return self._replay

    @property
    def graph(self):
        from .graph.store import GraphEngine

        self._open()
        if self._graph is None:
            self._graph = GraphEngine(self._db)
        return self._graph

    @property
    def capabilities(self):
        from .capabilities.manager import CapabilityManager

        self._open()
        if self._capabilities is None:
            self._capabilities = CapabilityManager(self._config, self._db, self._audit)
        return self._capabilities

    def launcher(self):
        from .sandbox.launcher import SandboxLauncher

        self._open()
        return SandboxLauncher(self._config, self._db, self._audit)

    # -- output -----------------------------------------------------------
    def emit(
        self,
        data: dict[str, Any],
        *,
        title: str | None = None,
        lines: list[str] | None = None,
    ) -> None:
        if self.json:
            print(json.dumps(data, indent=2, sort_keys=True, default=str))
            return
        if title:
            print(title)
        if lines:
            for line in lines:
                print(line)
        elif not self.quiet:
            print(json.dumps(data, indent=2, sort_keys=True, default=str))


def _read_text(value: str | None, file_path: str | None) -> str:
    if value is not None and file_path is not None:
        raise UsageError("use either --content or --file, not both")
    if file_path:
        if file_path == "-":
            return sys.stdin.read()
        try:
            return Path(file_path).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            raise UsageError(f"cannot read {file_path}: {exc}") from exc
    if value is not None:
        return value
    raise UsageError("content is required", hint="Pass --content, --file, or --file - for stdin.")


def _json_arg(value: str | None, *, name: str) -> Any:
    if value is None:
        return None
    text = value
    if not value.lstrip().startswith(("{", "[", '"')):
        path = Path(value).expanduser()
        if path.is_file():
            text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except ValueError as exc:
        raise UsageError(f"{name} is not valid JSON: {exc}") from exc


def _evidence(args: argparse.Namespace) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw in getattr(args, "evidence", None) or []:
        parsed = _json_arg(raw, name="--evidence")
        if isinstance(parsed, dict):
            items.append(parsed)
        elif isinstance(parsed, list):
            items.extend(parsed)
        else:
            raise UsageError("--evidence must contain a JSON object or array")
    for url in getattr(args, "evidence_url", None) or []:
        items.append({"kind": "url", "ref": url})
    for statement in getattr(args, "evidence_declaration", None) or []:
        items.append({"kind": "human_statement", "ref": statement, "note": "declared via CLI"})
    return items


def _table(rows: list[list[str]], headers: list[str]) -> list[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    out = ["  ".join(header.ljust(widths[i]) for i, header in enumerate(headers))]
    out.append("  ".join("-" * width for width in widths))
    for row in rows:
        out.append("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))
    return out


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------


def cmd_init(ctx: Context) -> int:
    from .state.project import initialize_project

    args = ctx.args
    project = initialize_project(ctx.root, name=args.name)
    data = {
        "ok": True,
        "project": {
            "id": project.config.project_id,
            "name": project.config.project_name,
            "root": str(project.root),
        },
        "state_version": project.initial_state["state_version"],
        "next": [
            "agentvault status",
            "agentvault state lock --reason 'initial baseline'",
            "agentvault sandbox doctor",
        ],
    }
    ctx.emit(
        data,
        title=f"{PROJECT_NAME} initialised",
        lines=[
            f"Project : {project.config.project_name} ({project.config.project_id})",
            f"Root    : {project.root}",
            f"State   : version {project.initial_state['state_version']}",
            "",
            "Next:",
            "  agentvault state lock --reason 'initial baseline'",
            "  agentvault sandbox doctor",
        ],
    )
    return 0


def cmd_status(ctx: Context) -> int:
    from .state.project import project_status

    data = project_status(ctx.config, ctx.db, ctx.audit, ctx.state)
    trust = ", ".join(f"{k}={v}" for k, v in sorted(data["memory"]["trust_counts"].items())) or "none"
    lines = [
        f"Project      : {data['project']['name']} ({data['project']['id']})",
        f"State        : version {data['state']['version']}  locked={data['state']['locked']}  "
        f"integrity={data['state']['integrity'][:19]}...",
        f"Tracked files: {data['state']['files']}",
        f"Memory       : {trust}",
        f"Transactions : {data['transactions']['active']} active",
        f"Approvals    : {data['approvals']['pending']} pending",
        f"Paused flows : {data['workflows']['paused']}",
        f"Audit        : {data['audit']['events']} events",
    ]
    ctx.emit(data, title=f"{PROJECT_NAME} {__version__}", lines=lines)
    return 0


def cmd_doctor(ctx: Context) -> int:
    from .sandbox.capabilities import capability_report
    from .sandbox.policy import load_policy

    args = ctx.args
    data: dict[str, Any] = {
        "ok": True,
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "project": None,
        "state": None,
        "audit": None,
        "database": None,
        "sandbox": None,
        "dependencies": {
            "crypto": _module_available("cryptography"),
            "mcp": _module_available("mcp"),
        },
    }
    problems: list[str] = []
    lines = [f"{PROJECT_NAME} {__version__}  python {platform.python_version()}"]

    try:
        ctx._open()
    except AgentVaultError as exc:
        data["project"] = {"error": exc.message}
        lines.append(f"Project : {exc.message}")
    else:
        state_report = ctx.state.verify(deep=args.deep)
        audit_report = ctx.audit.verify().to_dict()
        database = ctx.db.integrity_check()
        data["project"] = {"id": ctx.config.project_id, "root": str(ctx.config.root)}
        data["state"] = state_report
        data["audit"] = audit_report
        data["database"] = database
        if not state_report["ok"]:
            problems.append("state integrity")
        if not audit_report["ok"]:
            problems.append("audit chain")
        if database != "ok":
            problems.append("database")
        lines.append(f"Project : {ctx.config.project_name} ({ctx.config.project_id})")
        lines.append(f"State   : {'OK' if state_report['ok'] else 'FAIL'} version {state_report.get('state_version')}")
        lines.append(
            f"Audit   : {'OK' if audit_report['ok'] else 'FAIL'} "
            f"{audit_report.get('checked', 0)} events"
        )
        lines.append(f"Database: {database}")

    if data["project"] and "error" not in data["project"]:
        try:
            policy = load_policy(ctx.config, profile=args.profile)
            report = ctx.launcher().doctor(profile=args.profile)
        except AgentVaultError as exc:
            data["sandbox"] = {"ok": False, "error": exc.message}
            lines.append(f"Sandbox : unavailable ({exc.message})")
            if args.require_sandbox:
                problems.append("sandbox")
        else:
            data["sandbox"] = report
            readiness = report["readiness"]
            lines.append(
                f"Sandbox : {'READY' if readiness['ready'] else 'BLOCKED'} profile={policy.profile} "
                f"network={policy.network}"
            )
            for item in readiness["controls"]:
                mark = "OK" if item["ok"] else "MISSING"
                lines.append(f"  [{mark:7}] {item['name']:<20} {item['detail'][:100]}")
            if not readiness["ready"] and args.require_sandbox:
                problems.append("sandbox")
    else:
        report = capability_report(identity=args.identity)
        data["sandbox"] = report
        lines.append("Sandbox : machine capability report (no project)")
        for name, item in report["controls"].items():
            if name == "lsm" or not isinstance(item, dict):
                continue
            ok = item.get("available", item.get("functional", False))
            lines.append(f"  [{'OK' if ok else 'MISSING':7}] {name:<20} {str(item.get('detail',''))[:100]}")

    data["ok"] = not problems
    data["problems"] = problems
    if problems:
        lines.append("")
        lines.append("Problems: " + ", ".join(problems))
    ctx.emit(data, title=None, lines=None if ctx.json else lines)
    return 0 if not problems else 1


def _module_available(name: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(name) is not None


# -- state ------------------------------------------------------------------
def cmd_state_show(ctx: Context) -> int:
    doc = ctx.state.load()
    if ctx.json:
        ctx.emit(doc)
        return 0
    lines = [
        f"Version   : {doc['state_version']}",
        f"Locked    : {doc['locked']}",
        f"Integrity : {doc['integrity']['digest']}",
        f"Audit     : seq {doc['audit']['count']} head {doc['audit']['head'][:19]}...",
        f"Files     : {len(doc['files'])}",
        f"Memories  : {len(doc.get('memories', []))}",
        f"Agents    : {len(doc.get('agents', []))}",
        f"Constraints: {len(doc.get('constraints', []))}",
    ]
    ctx.emit(doc, title=f"State {doc['state_version']}", lines=lines)
    return 0


def cmd_state_verify(ctx: Context) -> int:
    report = ctx.state.verify(deep=ctx.args.deep)
    if ctx.json:
        ctx.emit(report)
    else:
        lines = [
            f"State     : {'OK' if report['ok'] else 'FAIL'}",
            f"Version   : {report.get('state_version')}",
            f"Integrity : {report.get('integrity')}",
            f"Files     : {report['files']['checked']} checked, "
            f"{len(report['files']['modified'])} modified, {len(report['files']['missing'])} missing",
        ]
        for error in report["errors"]:
            lines.append(f"  error: {error}")
        ctx.emit(report, lines=lines)
    return 0 if report["ok"] else 4


def cmd_state_lock(ctx: Context) -> int:
    args = ctx.args
    doc = ctx.state.lock(
        actor=ctx.actor, reason=args.reason, paths=args.path or None, approval_id=args.approval
    )
    data = {"ok": True, "state_version": doc["state_version"], "files": len(doc["files"]), "locked": doc["locked"]}
    ctx.emit(
        data,
        title="State locked",
        lines=[
            f"Version: {doc['state_version']}",
            f"Files  : {len(doc['files'])}",
            f"Locked : {doc['locked']}",
        ],
    )
    return 0


def cmd_state_unlock(ctx: Context) -> int:
    doc = ctx.state.unlock(actor=ctx.actor, reason=ctx.args.reason, approval_id=ctx.args.approval)
    ctx.emit(
        {"ok": True, "state_version": doc["state_version"], "locked": doc["locked"]},
        title="State unlocked",
        lines=[f"Version: {doc['state_version']}", f"Locked : {doc['locked']}"],
    )
    return 0


def cmd_state_sync(ctx: Context) -> int:
    doc = ctx.state.sync(actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit(
        {"ok": True, "state_version": doc["state_version"]},
        title="State synchronised",
        lines=[f"Version: {doc['state_version']}"],
    )
    return 0


def cmd_state_diff(ctx: Context) -> int:
    data = ctx.state.diff(ctx.args.from_version, ctx.args.to_version)
    if ctx.json:
        ctx.emit(data)
        return 0
    rows = [
        [item["path"], item["change"], "yes" if item.get("protected") else ""]
        for item in data.get("changes", [])
    ]
    ctx.emit(
        data,
        title=f"State diff {data.get('from_version')} -> {data.get('to_version')}",
        lines=_table(rows, ["PATH", "CHANGE", "PROTECTED"]) if rows else ["No changes."],
    )
    return 0


def cmd_state_history(ctx: Context) -> int:
    rows = ctx.state.versions()
    data = {"ok": True, "versions": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [row.get("version"), row.get("created_at", ""), row.get("actor", ""), (row.get("reason") or "")[:60]]
        for row in rows
    ]
    ctx.emit(data, title="State history", lines=_table(table, ["VERSION", "CREATED", "ACTOR", "REASON"]))
    return 0


def cmd_state_rollback(ctx: Context) -> int:
    doc = ctx.state.rollback(
        to_version=ctx.args.to,
        actor=ctx.actor,
        reason=ctx.args.reason,
        approval_id=ctx.args.approval,
    )
    ctx.emit(
        {"ok": True, "state_version": doc["state_version"], "rollback": doc.get("rollback")},
        title="State rolled back",
        lines=[f"Version: {doc['state_version']}", f"Reason : {ctx.args.reason}"],
    )
    return 0


def cmd_state_export(ctx: Context) -> int:
    path = ctx.state.export(ctx.args.file, force=ctx.args.force)
    ctx.emit({"ok": True, "path": path}, title="State exported", lines=[f"File: {path}"])
    return 0


def cmd_state_import(ctx: Context) -> int:
    doc = ctx.state.import_file(
        ctx.args.file, actor=ctx.actor, reason=ctx.args.reason, approval_id=ctx.args.approval
    )
    ctx.emit(
        {"ok": True, "state_version": doc["state_version"], "origin": doc.get("origin")},
        title="State imported",
        lines=[f"Version: {doc['state_version']}"],
    )
    return 0


def cmd_state_add_agent(ctx: Context) -> int:
    doc = ctx.state.add_agent(actor=ctx.actor, agent=ctx.args.agent, role=ctx.args.role)
    ctx.emit(
        {"ok": True, "state_version": doc["state_version"], "agent": ctx.args.agent},
        title="Agent registered",
        lines=[f"State version: {doc['state_version']}"],
    )
    return 0


def cmd_state_add_constraint(ctx: Context) -> int:
    doc = ctx.state.add_constraint(actor=ctx.actor, text=ctx.args.text, severity=ctx.args.severity)
    ctx.emit(
        {"ok": True, "state_version": doc["state_version"], "constraint": ctx.args.text},
        title="Constraint added",
        lines=[f"State version: {doc['state_version']}"],
    )
    return 0


# -- memory -----------------------------------------------------------------
def cmd_memory_propose(ctx: Context) -> int:
    args = ctx.args
    content = _read_text(args.content, args.file)
    source = _json_arg(args.source, name="--source")
    workflow = args.workflow
    if workflow and not workflow.startswith("wf_"):
        raise ValidationError("--workflow must start with wf_")
    result = ctx.memory.propose(
        actor=ctx.actor,
        content=content,
        subject=args.subject,
        evidence=_evidence(args),
        source=source,
        parent_refs=args.parent or None,
        workflow_id=workflow,
    )
    ctx.emit(
        result,
        title="Memory proposed",
        lines=[
            f"Transaction: {result['transaction_id']}",
            f"Memory     : {result['memory_id']}",
            f"Quarantined: {result['quarantined']}",
            f"Next       : agentvault memory validate {result['transaction_id']}",
        ],
    )
    return 0


def cmd_memory_validate(ctx: Context) -> int:
    result = ctx.memory.validate(ctx.args.id, actor=ctx.actor)
    validation = result["validation"]
    if ctx.json:
        ctx.emit(result)
        return 0
    lines = [f"Valid: {validation['ok']}"]
    for check in validation["checks"]:
        mark = "ok" if check["ok"] else ("BLOCK" if check.get("blocking") else "warn")
        lines.append(f"  [{mark:5}] {check['name']}: {check['detail']}")
    if "transaction" in result:
        lines.append(f"Transaction: {result['transaction']['status']}")
    lines.append(f"Eligible for: {validation['eligible_for']}")
    ctx.emit(result, lines=lines)
    return 0 if validation["ok"] else 1


def cmd_memory_commit(ctx: Context) -> int:
    result = ctx.memory.commit(ctx.args.id, actor=ctx.actor)
    memory = result.get("memory", result)
    if ctx.json:
        ctx.emit(result)
    else:
        ctx.emit(
            result,
            title="Memory committed",
            lines=[
                f"Memory: {memory['id']}",
                f"Trust : {memory['trust']}",
                f"Status: {memory['status']}",
            ],
        )
    return 0


def cmd_memory_promote(ctx: Context) -> int:
    result = ctx.memory.promote(
        ctx.args.id,
        target=ctx.args.to,
        actor=ctx.actor,
        approval_id=ctx.args.approval,
        reason=ctx.args.reason,
    )
    memory = result["memory"]
    ctx.emit(
        result,
        title="Memory promoted",
        lines=[
            f"Memory: {memory['id']}",
            f"Trust : {memory['trust']}",
            f"Approval: {result.get('approval_id')}",
        ],
    )
    return 0


def cmd_memory_revoke(ctx: Context) -> int:
    result = ctx.memory.revoke(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit(
        result,
        title="Memory revoked",
        lines=[
            f"Memory: {result['memory']['id']}",
            f"Trust : {result['memory']['trust']}",
            f"Affected memories: {len(result.get('impact', {}).get('affected', {}).get('memories', []))}",
        ],
    )
    return 0


def cmd_memory_rollback(ctx: Context) -> int:
    result = ctx.memory.rollback(
        ctx.args.id, to_version=ctx.args.to, actor=ctx.actor, reason=ctx.args.reason
    )
    ctx.emit(
        result,
        title="Memory rolled back",
        lines=[f"Memory: {ctx.args.id}", f"Version: {result['memory']['version']}"],
    )
    return 0


def cmd_memory_show(ctx: Context) -> int:
    memory = ctx.memory.get(ctx.args.id)
    if ctx.json:
        ctx.emit(memory)
        return 0
    lines = [
        f"Memory   : {memory['id']}",
        f"Trust    : {memory['trust']}  version {memory['version']}  status {memory['status']}",
        f"Subject  : {memory['subject']}",
        f"Hash     : {memory['content_hash']}",
        f"Parents  : {', '.join(memory['parent_refs']) or 'none'}",
        f"Evidence : {len(memory['evidence'])} item(s)",
        "",
        memory["content"],
    ]
    ctx.emit(memory, lines=lines)
    return 0


def cmd_memory_history(ctx: Context) -> int:
    rows = ctx.memory.history(ctx.args.id)
    data = {"ok": True, "memory_id": ctx.args.id, "versions": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [row["version"], row.get("ts", ""), row.get("actor", ""), (row.get("note") or "")[:60]]
        for row in rows
    ]
    ctx.emit(data, title="Memory history", lines=_table(table, ["VERSION", "TIMESTAMP", "ACTOR", "NOTE"]))
    return 0


def cmd_memory_list(ctx: Context) -> int:
    args = ctx.args
    rows = ctx.memory.list(
        trust=args.trust,
        subject=args.subject,
        quarantined=args.quarantined,
        needs_revalidation=args.needs_revalidation,
        limit=args.limit,
    )
    data = {"ok": True, "count": len(rows), "memories": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [row["id"], row["trust"], str(row["version"]), "Q" if row["quarantined"] else "", row["subject"][:60]]
        for row in rows
    ]
    ctx.emit(data, title=f"Memories ({len(rows)})", lines=_table(table, ["ID", "TRUST", "VER", "Q", "SUBJECT"]))
    return 0


def cmd_memory_consume(ctx: Context) -> int:
    result = ctx.memory.consume(
        ctx.args.id, actor=ctx.actor, decision=ctx.args.decision, files=ctx.args.file or ()
    )
    ctx.emit(
        result,
        title="Memory consumed",
        lines=[
            f"Memory: {ctx.args.id}",
            f"Trust : {result.get('trust')}",
            f"Files : {len(result.get('files', []))}",
        ],
    )
    return 0


def cmd_memory_impact(ctx: Context) -> int:
    data = ctx.memory.impact(ctx.args.id)
    return _emit_impact(ctx, data, ctx.args.id)


def cmd_memory_needs_revalidation(ctx: Context) -> int:
    rows = ctx.memory.needs_revalidation()
    data = {"ok": True, "count": len(rows), "memories": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    ctx.emit(
        data,
        title="Memories needing revalidation",
        lines=[f"{row['id']}  {row['trust']}  {row['subject'][:70]}" for row in rows] or ["None."],
    )
    return 0


def _emit_impact(ctx: Context, data: dict[str, Any], identifier: str) -> int:
    if ctx.json:
        ctx.emit(data)
        return 0
    affected = data["affected"]
    lines = [
        f"Root: {identifier}",
        f"Memories : {', '.join(affected['memories']) or 'none'}",
        f"Agents   : {', '.join(affected['agents']) or 'none'}",
        f"Decisions: {', '.join(affected['decisions']) or 'none'}",
        f"Files    : {', '.join(affected['files'][:20]) or 'none'}",
    ]
    ctx.emit(data, title="Impact report", lines=lines)
    return 0


# -- transactions -----------------------------------------------------------
def cmd_tx_list(ctx: Context) -> int:
    rows = ctx.transactions.list(status=ctx.args.status, limit=ctx.args.limit)
    data = {"ok": True, "count": len(rows), "transactions": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [row["id"], row["kind"], row["status"], row["requested_by"], row["created_at"]]
        for row in rows
    ]
    ctx.emit(data, title="Transactions", lines=_table(table, ["ID", "KIND", "STATUS", "REQUESTED BY", "CREATED"]))
    return 0


def cmd_tx_show(ctx: Context) -> int:
    data = ctx.transactions.get(ctx.args.id)
    if ctx.json:
        ctx.emit(data)
        return 0
    lines = [
        f"ID       : {data['id']}",
        f"Kind     : {data['kind']}",
        f"Status   : {data['status']}",
        f"Requested: {data['requested_by']} at {data['created_at']}",
        f"Expires  : {data['expires_at']}",
        f"State    : version {data['state_version']}",
    ]
    ctx.emit(data, lines=lines)
    return 0


def cmd_tx_reject(ctx: Context) -> int:
    data = ctx.transactions.reject(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit({"ok": True, "transaction": data}, title="Transaction rejected", lines=[f"Status: {data['status']}"])
    return 0


def cmd_tx_cancel(ctx: Context) -> int:
    data = ctx.transactions.cancel(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit({"ok": True, "transaction": data}, title="Transaction cancelled", lines=[f"Status: {data['status']}"])
    return 0


# -- approvals --------------------------------------------------------------
def cmd_approval_list(ctx: Context) -> int:
    rows = ctx.approvals.list(status=ctx.args.status, limit=ctx.args.limit)
    data = {"ok": True, "count": len(rows), "approvals": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [row["id"], row["status"], row["risk"], row["operation"], row["requested_by"], row["summary"][:50]]
        for row in rows
    ]
    ctx.emit(
        data,
        title="Approvals",
        lines=_table(table, ["ID", "STATUS", "RISK", "OPERATION", "REQUESTED BY", "SUMMARY"]),
    )
    return 0


def cmd_approval_show(ctx: Context) -> int:
    data = ctx.approvals.get(ctx.args.id)
    if ctx.json:
        ctx.emit(data)
        return 0
    lines = [
        f"ID       : {data['id']}",
        f"Status   : {data['status']}  risk {data['risk']}",
        f"Operation: {data['operation']}",
        f"Resource : {data['resource']} @ version {data['resource_version']}",
        f"Requested: {data['requested_by']} at {data['requested_at']}",
        f"Expires  : {data['expires_at']}",
        f"Summary  : {data['summary']}",
        f"Params   : {json.dumps(data['params'], sort_keys=True)}",
    ]
    ctx.emit(data, lines=lines)
    return 0


def cmd_approval_approve(ctx: Context) -> int:
    data = ctx.approvals.approve(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit(
        {"ok": True, "approval": data},
        title="Approval granted",
        lines=[f"ID: {data['id']}", f"Decided by: {data.get('decided_by')}"],
    )
    return 0


def cmd_approval_reject(ctx: Context) -> int:
    data = ctx.approvals.reject(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit({"ok": True, "approval": data}, title="Approval rejected", lines=[f"ID: {data['id']}"])
    return 0


def cmd_approval_revoke(ctx: Context) -> int:
    data = ctx.approvals.revoke(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit({"ok": True, "approval": data}, title="Approval revoked", lines=[f"ID: {data['id']}"])
    return 0


# -- audit ------------------------------------------------------------------
def cmd_audit_verify(ctx: Context) -> int:
    report = ctx.audit.verify(check_signatures=not ctx.args.no_signatures).to_dict()
    if ctx.json:
        ctx.emit(report)
    else:
        lines = [
            f"Chain    : {'OK' if report['ok'] else 'FAIL'}",
            f"Events   : {report['checked']}",
            f"Signed   : {report.get('signed_events', 0)} ({report.get('signatures_valid', 0)} valid)",
            f"First bad: {report.get('first_bad_seq')}",
        ]
        for error in report.get("errors", [])[:20]:
            lines.append(f"  error: {error}")
        ctx.emit(report, lines=lines)
    return 0 if report["ok"] else 4


def cmd_audit_log(ctx: Context) -> int:
    rows = ctx.audit.events(
        limit=ctx.args.limit,
        event_type=ctx.args.type,
        resource=ctx.args.resource,
        workflow_id=ctx.args.workflow,
    )
    data = {"ok": True, "count": len(rows), "events": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [row["seq"], row["ts"], row["actor"], row["event_type"], row["outcome"], row["hash"][:15] + "..."]
        for row in rows
    ]
    ctx.emit(data, title="Audit events", lines=_table(table, ["SEQ", "TIME", "ACTOR", "EVENT", "OUTCOME", "HASH"]))
    return 0


def cmd_audit_export(ctx: Context) -> int:
    count = ctx.audit.export_jsonl(ctx.args.file, include_signatures=not ctx.args.no_signatures)
    ctx.emit(
        {"ok": True, "events": count, "path": str(Path(ctx.args.file).expanduser())},
        title="Audit exported",
        lines=[f"Events: {count}", f"File  : {ctx.args.file}"],
    )
    return 0


def cmd_audit_sign(ctx: Context) -> int:
    count = ctx.audit.sign_unsigned(key_id=ctx.args.key_id)
    ctx.emit({"ok": True, "signed": count}, title="Audit signed", lines=[f"Newly signed events: {count}"])
    return 0


def cmd_audit_head(ctx: Context) -> int:
    seq, head = ctx.audit.head()
    ctx.emit({"ok": True, "seq": seq, "head": head}, title="Audit head", lines=[f"Seq : {seq}", f"Head: {head}"])
    return 0


# -- workflows --------------------------------------------------------------
def cmd_workflow_start(ctx: Context) -> int:
    args = ctx.args
    budget = _json_arg(args.budget, name="--budget")
    data = ctx.monitor.start(actor=ctx.actor, workflow_id=args.id, name=args.name, budget=budget)
    ctx.emit(
        data,
        title="Workflow started",
        lines=[f"Workflow: {data['id']}", f"Status  : {data['status']}", f"Budget  : {json.dumps(data['budget'])}"],
    )
    return 0


def cmd_workflow_list(ctx: Context) -> int:
    rows = ctx.monitor.list(status=ctx.args.status, limit=ctx.args.limit)
    data = {"ok": True, "count": len(rows), "workflows": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [[row["id"], row["status"], (row["meta"] or {}).get("name", ""), row["started_at"]] for row in rows]
    ctx.emit(data, title="Workflows", lines=_table(table, ["ID", "STATUS", "NAME", "STARTED"]))
    return 0


def cmd_workflow_status(ctx: Context) -> int:
    data = ctx.monitor.status(ctx.args.id)
    if ctx.json:
        ctx.emit(data)
        return 0
    usage = data["usage"]
    lines = [
        f"Workflow : {data['workflow']['id']}  {data['workflow']['status']}",
        f"Steps    : {usage['steps']}  failures {sum(1 for e in ctx.monitor.events(ctx.args.id) if e['outcome'] != 'success')}",
        f"Tokens   : {usage['tokens'] if usage['tokens'] is not None else 'not supplied'}",
        f"Cost USD : {usage['cost_usd'] if usage['cost_usd'] is not None else 'not supplied'}",
        f"Elapsed  : {data['elapsed_seconds']}s",
        f"Chain    : {' -> '.join(data['chain']) or 'none'}",
    ]
    if data["pauses"]:
        lines.append(f"Pauses   : {len(data['pauses'])} (latest: {data['pauses'][0].get('reason')})")
    ctx.emit(data, lines=lines)
    return 0


def cmd_workflow_record(ctx: Context) -> int:
    args = ctx.args
    detail = _json_arg(args.detail, name="--detail") or {}
    data = ctx.monitor.record(
        args.id,
        actor=ctx.actor,
        action=args.action,
        action_key=args.key,
        outcome=args.outcome,
        detail=detail,
        tokens=args.tokens,
        cost_usd=args.cost,
        retries=args.retries,
        handoff_to=args.handoff,
    )
    ctx.emit({"ok": True, "workflow": data}, title="Step recorded", lines=[f"Workflow status: {data['status']}"])
    return 0


def cmd_workflow_events(ctx: Context) -> int:
    rows = ctx.monitor.events(ctx.args.id, limit=ctx.args.limit)
    data = {"ok": True, "count": len(rows), "events": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [[row["id"], row["agent"], row["action"][:50], row["outcome"], row["ts"]] for row in rows]
    ctx.emit(data, title="Workflow events", lines=_table(table, ["ID", "AGENT", "ACTION", "OUTCOME", "TIME"]))
    return 0


def cmd_workflow_pause(ctx: Context) -> int:
    data = ctx.monitor.pause(ctx.args.id, actor=ctx.actor, reason=ctx.args.reason)
    ctx.emit({"ok": True, "workflow": data}, title="Workflow paused", lines=[f"Workflow: {data['id']}"])
    return 0


def cmd_workflow_resume(ctx: Context) -> int:
    data = ctx.monitor.resume(ctx.args.id, actor=ctx.actor, approval_id=ctx.args.approval)
    ctx.emit({"ok": True, "workflow": data}, title="Workflow resumed", lines=[f"Status: {data['status']}"])
    return 0


def cmd_workflow_record_tool(ctx: Context) -> int:
    args = ctx.args
    request = _json_arg(args.request, name="--request")
    response = _json_arg(args.response, name="--response")
    if request is None or response is None:
        raise UsageError("--request and --response are required")
    data = ctx.monitor.record_tool(
        args.id,
        actor=ctx.actor,
        tool=args.tool,
        request=request,
        response=response,
        status=args.status,
        live=args.live,
        lease_id=args.lease,
    )
    ctx.emit({"ok": True, **data}, title="Tool call recorded", lines=[f"Event: {data['id']}"])
    return 0


# -- replay -----------------------------------------------------------------
def cmd_replay_run(ctx: Context) -> int:
    data = ctx.replay.replay(ctx.args.id, mode=ctx.args.mode)
    if ctx.json:
        ctx.emit(data)
        return 0
    lines = [
        f"Workflow : {data['workflow_id']}",
        f"Status   : {data['status']}",
        f"Steps    : {data['steps']}",
        f"Tools    : {data['tools_replayed']} (recorded responses only)",
        f"Divergences: {len(data['divergences'])}",
    ]
    for item in data["divergences"][:10]:
        lines.append(f"  divergence: {item}")
    ctx.emit(data, title="Recorded replay", lines=lines)
    return 0 if data["status"] == "ok" else 1


def cmd_replay_timeline(ctx: Context) -> int:
    rows = ctx.replay.timeline(ctx.args.id)
    data = {"ok": True, "count": len(rows), "timeline": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [[row.get("kind"), row.get("ts"), row.get("actor"), row.get("summary", "")[:60]] for row in rows]
    ctx.emit(data, title="Timeline", lines=_table(table, ["KIND", "TIME", "ACTOR", "SUMMARY"]))
    return 0


def cmd_replay_compare(ctx: Context) -> int:
    data = ctx.replay.compare(ctx.args.left, ctx.args.right)
    if ctx.json:
        ctx.emit(data)
        return 0
    lines = [
        f"Left : {data['left']['workflow_id']} steps={data['left']['steps']} failures={data['left']['failures']}",
        f"Right: {data['right']['workflow_id']} steps={data['right']['steps']} failures={data['right']['failures']}",
        f"Delta: {json.dumps(data['delta'], sort_keys=True)}",
    ]
    ctx.emit(data, title="Replay comparison", lines=lines)
    return 0


def cmd_replay_runs(ctx: Context) -> int:
    rows = ctx.replay.runs(ctx.args.workflow)
    data = {"ok": True, "count": len(rows), "runs": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [[row["id"], row["workflow_id"], row["status"], row["started_at"]] for row in rows]
    ctx.emit(data, title="Replay runs", lines=_table(table, ["ID", "WORKFLOW", "STATUS", "STARTED"]))
    return 0


def cmd_graph_show(ctx: Context) -> int:
    data = ctx.graph.get(ctx.args.id)
    if data is None:
        raise ValidationError(f"graph node not found: {ctx.args.id}")
    if ctx.json:
        ctx.emit(data)
        return 0
    ctx.emit(data, lines=[f"ID   : {data['id']}", f"Kind : {data['kind']}", f"Label: {data['label']}"])
    return 0


def cmd_graph_tree(ctx: Context) -> int:
    lines = ctx.graph.render_tree(ctx.args.id, max_depth=ctx.args.depth)
    data = {"ok": True, "identifier": ctx.args.id, "tree": lines}
    if ctx.json:
        ctx.emit(data)
        return 0
    ctx.emit(data, title="Dependency tree", lines=lines or ["(empty)"])
    return 0


# -- sandbox ----------------------------------------------------------------
def cmd_sandbox_doctor(ctx: Context) -> int:
    args = ctx.args
    try:
        ctx._open()
    except AgentVaultError:
        from .sandbox.capabilities import capability_report

        report = capability_report(identity=args.identity or "agentvault-agent")
        report["project"] = None
        ctx.emit(report, title=None, lines=None if ctx.json else _sandbox_lines(report))
        return 0
    report = ctx.launcher().doctor(profile=args.profile, policy_file=args.policy)
    ctx.emit(report, title=None, lines=None if ctx.json else _sandbox_lines(report))
    return 0 if report.get("ok") else 9


def _sandbox_lines(report: dict[str, Any]) -> list[str]:
    controls = report.get("controls", {})
    kernel = report.get("kernel", {})
    lines = [
        f"Kernel: {kernel.get('release', '?')} ({kernel.get('machine', '?')})",
        f"Limitations: {len(report.get('limitations', []))} documented",
    ]
    readiness = report.get("readiness")
    if readiness:
        lines.append(f"Profile: {readiness['profile']}  network={readiness['network_mode']}  "
                     f"{'READY' if readiness['ready'] else 'BLOCKED'}")
        for item in readiness["controls"]:
            lines.append(f"  [{'OK' if item['ok'] else 'MISSING':7}] {item['name']:<22} {item['detail'][:100]}")
    else:
        for name, item in controls.items():
            if not isinstance(item, dict):
                continue
            ok = item.get("available", item.get("functional", False))
            detail = item.get("detail") or item.get("version") or ""
            lines.append(f"  [{'OK' if ok else 'MISSING':7}] {name:<22} {str(detail)[:100]}")
    return lines


def cmd_sandbox_plan(ctx: Context) -> int:
    args = ctx.args
    command = list(getattr(args, "command", []) or [])
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        command = ["/usr/bin/true"]
    data = ctx.launcher().preview(
        command,
        profile=args.profile,
        policy_file=args.policy,
        allow_unrestricted_network=args.allow_unrestricted_network,
        lease_id=args.lease,
    )
    if ctx.json:
        ctx.emit(data)
        return 0
    plan = data["plan"]
    lines = [
        f"Profile : {plan['profile']}  network={plan['network']['mode']}",
        f"Command : {' '.join(plan['target']['argv'])[:120]}",
        f"Digest  : {plan['plan_digest']}",
        f"Identity: {plan['identity']['name']} uid={plan['identity']['uid']}",
        f"Mounts  : {len(plan['mounts'])}",
        f"Landlock: {len(plan['landlock'])} rules",
        f"Seccomp : {len(plan['seccomp']['deny'])} denied syscalls",
        f"Ready   : {data['readiness']['ready']}",
    ]
    if data["readiness"]["missing"]:
        lines.append("Missing : " + ", ".join(data["readiness"]["missing"]))
    ctx.emit(data, title="Sandbox plan (preview)", lines=lines)
    return 0 if data["ok"] else 9


def _sandbox_command(args: argparse.Namespace) -> list[str]:
    command = list(getattr(args, "command", []) or [])
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise UsageError("a command is required, e.g. agentvault sandbox run -- python3 script.py")
    return command


def cmd_sandbox_run(ctx: Context) -> int:
    args = ctx.args
    command = _sandbox_command(args)
    report = ctx.launcher().run(
        command,
        actor=ctx.actor,
        profile=args.profile,
        policy_file=args.policy,
        allow_unrestricted_network=args.allow_unrestricted_network,
        lease_id=args.lease,
    )
    if ctx.json:
        ctx.emit(report)
    else:
        lines = [
            f"Run      : {report['run_id']}",
            f"Status   : {report['status']}  exit={report['exit_code']}  duration={report['duration_ms']}ms",
            f"Profile  : {report['profile']}  network={report['network_mode']}",
            f"Identity : {report['identity']['name']} uid={report['identity']['uid']}",
            f"Verified : {report['enforcement_verified']}",
        ]
        problems = report["enforcement"]["problems"]
        if problems:
            lines.append("Problems : " + ", ".join(problems))
        if report["stdout"]:
            lines.append("")
            lines.append("--- stdout ---")
            lines.extend(report["stdout"].rstrip("\n").splitlines())
        if report["stderr"]:
            lines.append("")
            lines.append("--- stderr ---")
            lines.extend(report["stderr"].rstrip("\n").splitlines())
        ctx.emit(report, lines=lines)
    if not report["enforcement_verified"]:
        return 9
    exit_code = report.get("exit_code") or 0
    return 0 if exit_code == 0 else 1


def cmd_sandbox_runs(ctx: Context) -> int:
    rows = ctx.launcher().runs(limit=ctx.args.limit)
    data = {"ok": True, "count": len(rows), "runs": rows}
    if ctx.json:
        ctx.emit(data)
        return 0
    table = [
        [
            row["id"],
            row["profile"],
            row["status"],
            str(row["exit_code"]),
            "yes" if row["enforcement_verified"] else "NO",
            row["started_at"],
        ]
        for row in rows
    ]
    ctx.emit(
        data,
        title="Sandbox runs",
        lines=_table(table, ["ID", "PROFILE", "STATUS", "EXIT", "VERIFIED", "STARTED"]),
    )
    return 0


def cmd_sandbox_identity(ctx: Context) -> int:
    from .sandbox.identity import DEFAULT_NAME, describe_identity, ensure_identity

    args = ctx.args
    name = args.name or DEFAULT_NAME
    if args.action == "ensure":
        data = {"ok": True, "identity": ensure_identity(name, uid=args.uid), "created_or_existing": True}
        ctx.emit(
            data,
            title="Sandbox identity",
            lines=[
                f"Name: {data['identity']['name']}",
                f"UID : {data['identity']['uid']}",
                f"GID : {data['identity']['gid']}",
            ],
        )
        return 0
    data = describe_identity(name)
    ctx.emit(
        {"ok": data.get("exists", False), "identity": data},
        title="Sandbox identity",
        lines=[
            f"Name    : {name}",
            f"Exists  : {data.get('exists')}",
            f"UID/GID : {data.get('uid')}/{data.get('gid')}" if data.get("exists") else f"Detail  : {data.get('detail')}",
        ],
    )
    return 0 if data.get("exists") else 5


# -- agent identities / capability leases -----------------------------------
def _csv(values: list[str] | None) -> list[str]:
    result: list[str] = []
    for value in values or []:
        for item in str(value).split(","):
            item = item.strip()
            if item:
                result.append(item)
    return result


def _lease_issue_kwargs(args: argparse.Namespace) -> dict[str, Any]:
    resources: dict[str, int] = {}
    for key, attr in (
        ("cpu_seconds", "cpu_seconds"),
        ("cpu_percent", "cpu_percent"),
        ("memory_mb", "memory_mb"),
        ("storage_mb", "storage_mb"),
        ("pids", "pids"),
        ("timeout_seconds", "timeout_seconds"),
        ("file_size_mb", "file_size_mb"),
        ("open_files", "open_files"),
    ):
        value = getattr(args, attr, None)
        if value is not None:
            resources[key] = value
    return {
        "operations": _csv(args.operations),
        "filesystem": {
            "read": _csv(getattr(args, "read", None)),
            "write": _csv(getattr(args, "write", None)),
        },
        "network": _csv(getattr(args, "network", None)),
        "resources": resources,
        "tool_budget": getattr(args, "tool_budget", None),
        "ttl_minutes": getattr(args, "ttl_minutes", None),
    }


def cmd_agent(ctx: Context) -> int:
    from .errors import UsageError

    args = ctx.args
    manager = ctx.capabilities
    action = args.agent_action
    if action == "register":
        agent = manager.register_agent(
            name=args.name,
            registered_by=ctx.actor,
            owner=args.owner,
            os_user=args.os_user,
            os_uid=args.os_uid,
        )
        ctx.emit(
            {"ok": True, "agent": agent},
            title="Agent identity",
            lines=[
                f"Name : {agent['name']}",
                f"ID   : {agent['id']}",
                f"Actor: {agent['actor']}",
                f"Owner: {agent['owner']}",
                f"OS   : {agent.get('os_user') or '-'} uid={agent.get('os_uid') if agent.get('os_uid') is not None else '-'}",
            ],
        )
        return 0
    if action == "list":
        agents = manager.list_agents(status=args.status)
        data = {"ok": True, "count": len(agents), "agents": agents}
        if ctx.json:
            ctx.emit(data)
            return 0
        table = [
            [item["name"], item["id"], item["actor"], item["status"], item["owner"]]
            for item in agents
        ]
        ctx.emit(
            data,
            title="Agent identities",
            lines=_table(table, ["NAME", "ID", "ACTOR", "STATUS", "OWNER"]),
        )
        return 0
    if action == "show":
        agent = manager.get_agent(args.identifier)
        ctx.emit({"ok": True, "agent": agent}, title="Agent identity")
        return 0
    if action == "disable":
        agent = manager.disable_agent(
            args.identifier, disabled_by=ctx.actor, reason=args.reason
        )
        ctx.emit(
            {"ok": True, "agent": agent},
            title="Agent disabled",
            lines=[
                f"Name    : {agent['name']}",
                f"Status  : {agent['status']}",
                f"Revoked : {', '.join(agent['revoked_leases']) or '(none)'}",
            ],
        )
        return 0
    raise UsageError(f"unknown agent action: {action}")


def _emit_lease(ctx: Context, lease: dict[str, Any], *, title: str = "Capability lease") -> int:
    if ctx.json:
        ctx.emit({"ok": True, "lease": lease})
        return 0
    lines = [
        f"ID       : {lease['id']}",
        f"Agent    : {lease['agent_actor']} ({lease['agent_id']})",
        f"Status   : {lease['status']}",
        f"Issued by: {lease['issued_by']}",
        f"Parent   : {lease.get('parent_id') or '-'}",
        f"Expires  : {lease['expires_at']}",
        f"Ops      : {', '.join(lease['operations'])}",
        f"FS read  : {', '.join(lease['filesystem']['read']) or '(none)'}",
        f"FS write : {', '.join(lease['filesystem']['write']) or '(none)'}",
        f"Network  : {', '.join(lease['network']) or '(none)'}",
        f"Resources: {json.dumps(lease['resources'], sort_keys=True)}",
        f"Budget   : {lease['tool_calls_used']}/{lease['tool_budget']} used"
        + (" (unlimited)" if lease['tool_budget'] is None else ""),
        f"Binding  : {lease['binding']}{'' if lease['binding_valid'] else ' (INVALID)'}",
    ]
    ctx.emit({"ok": True, "lease": lease}, title=title, lines=lines)
    return 0


def cmd_capability(ctx: Context) -> int:
    from .errors import UsageError

    args = ctx.args
    manager = ctx.capabilities
    action = args.capability_action
    if action == "issue":
        lease = manager.issue(agent=args.agent, issued_by=ctx.actor, **_lease_issue_kwargs(args))
        return _emit_lease(ctx, lease, title="Capability lease issued")
    if action == "delegate":
        lease = manager.delegate(
            args.parent, agent=args.agent, issued_by=ctx.actor, **_lease_issue_kwargs(args)
        )
        return _emit_lease(ctx, lease, title="Capability lease delegated")
    if action == "list":
        leases = manager.list(agent=args.agent, status=args.status, limit=args.limit)
        data = {"ok": True, "count": len(leases), "leases": leases}
        if ctx.json:
            ctx.emit(data)
            return 0
        table = [
            [
                item["id"],
                item["agent_actor"],
                item["status"],
                str(item["tool_calls_used"]),
                "unlimited" if item["tool_budget"] is None else str(item["tool_budget"]),
                item["expires_at"],
            ]
            for item in leases
        ]
        ctx.emit(
            data,
            title="Capability leases",
            lines=_table(table, ["ID", "AGENT", "STATUS", "USED", "BUDGET", "EXPIRES"]),
        )
        return 0
    if action == "show":
        return _emit_lease(ctx, manager.get(args.lease))
    if action == "verify":
        lease = manager.verify(args.lease, operation=args.operation, actor=ctx.actor)
        return _emit_lease(ctx, lease, title="Capability lease verified")
    if action == "consume":
        result = manager.consume(
            args.lease, operation=args.operation, actor=ctx.actor, amount=args.amount
        )
        ctx.emit(
            {"ok": True, **result},
            title="Tool-call budget consumed",
            lines=[
                f"Lease   : {result['lease_id']}",
                f"Operation: {result['operation']}",
                f"Used    : {result['used']}/{result['budget']}",
                f"Remaining: {result['remaining']}",
            ],
        )
        return 0
    if action == "revoke":
        result = manager.revoke(
            args.lease, actor=ctx.actor, reason=args.reason, cascade=not args.no_cascade
        )
        ctx.emit(
            result,
            title="Capability lease revoked",
            lines=[
                f"Lease   : {result['lease_id']}",
                f"Revoked : {len(result['revoked'])} lease(s)",
                f"Runs    : {', '.join(result['runs_killed']) or '(none)'}",
            ],
        )
        return 0
    if action == "runs":
        runs = manager.list_runs(
            lease_id=args.lease, agent=args.agent, status=args.status, limit=args.limit
        )
        data = {"ok": True, "count": len(runs), "runs": runs}
        if ctx.json:
            ctx.emit(data)
            return 0
        table = [
            [
                item["id"],
                item["lease_id"],
                item["status"],
                str(item.get("pid") or "-"),
                item["started_at"],
            ]
            for item in runs
        ]
        ctx.emit(
            data,
            title="Agent runs",
            lines=_table(table, ["RUN", "LEASE", "STATUS", "PID", "STARTED"]),
        )
        return 0
    raise UsageError(f"unknown capability action: {action}")


def cmd_emergency(ctx: Context) -> int:
    from .errors import UsageError

    args = ctx.args
    manager = ctx.capabilities
    action = args.emergency_action
    if action == "status":
        status = manager.status()
        ctx.emit(
            {"ok": True, **status},
            title="Emergency status",
            lines=[
                f"Lockdown: {'ACTIVE' if status['lockdown']['active'] else 'off'}",
                f"Reason  : {status['lockdown'].get('reason') or '-'}",
                f"Agents  : {json.dumps(status['agents'], sort_keys=True)}",
                f"Leases  : {json.dumps(status['leases'], sort_keys=True)}",
                f"Runs    : {status['running_runs']} running",
            ],
        )
        return 0
    if action == "lockdown":
        status = manager.lockdown(actor=ctx.actor, reason=args.reason)
        ctx.emit({"ok": True, **status}, title="Project lockdown activated")
        return 0
    if action == "unlock":
        status = manager.unlock(actor=ctx.actor, reason=args.reason)
        ctx.emit({"ok": True, **status}, title="Project lockdown released")
        return 0
    if action == "kill":
        result = manager.kill(
            actor=ctx.actor,
            lease_id=args.lease,
            agent=args.agent,
            all_runs=args.all,
            reason=args.reason,
        )
        ctx.emit(
            result,
            title="Agent processes terminated",
            lines=[
                f"Killed: {result['count']}",
                f"Runs  : {', '.join(result['runs_killed']) or '(none)'}",
            ],
        )
        return 0
    raise UsageError(f"unknown emergency action: {action}")


# -- demo / mcp -------------------------------------------------------------
def cmd_demo(ctx: Context) -> int:
    from .demo.scenario import run_demo

    args = ctx.args
    report = run_demo(
        root=Path(args.directory).expanduser() if args.directory else None,
        keep=args.keep,
        json_output=ctx.json,
    )
    if ctx.json:
        ctx.emit(report)
    return 0 if report.get("ok") else 1


def cmd_mcp(ctx: Context) -> int:
    from .integrations.mcp_server import main as mcp_main

    return int(mcp_main(["--root", str(ctx.root)] + (["--readonly"] if ctx.args.readonly else [])) or 0)


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentvault",
        description=f"{PROJECT_NAME}: {TAGLINE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            principals:
              --actor human:alice     a human decision (approvals, direct state changes)
              --actor agent:planner   an agent (sensitive operations need approval)
              --actor system:name     internal/system principal

            exit codes:
              0 success, 1 validation, 2 usage/config, 3 authorization,
              4 integrity, 5 not found, 6 conflict, 7 approval, 8 paused,
              9 sandbox unavailable or unverified
            """
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROJECT_NAME} {__version__}")
    _add_common(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="Create a new project", parents=[COMMON])
    init.add_argument("--name", default=None, help="Human-readable project name")
    init.set_defaults(func=cmd_init)

    status = sub.add_parser("status", help="Show project status", parents=[COMMON])
    status.set_defaults(func=cmd_status)

    doctor = sub.add_parser("doctor", help="Check integrity and sandbox capabilities", parents=[COMMON])
    doctor.add_argument("--deep", action="store_true", help="Hash every tracked file")
    doctor.add_argument("--profile", default=None, help="Sandbox profile to check")
    doctor.add_argument("--identity", default=None, help="Sandbox identity to check")
    doctor.add_argument("--require-sandbox", action="store_true", help="Fail if the sandbox is not ready")
    doctor.set_defaults(func=cmd_doctor)

    # state
    state = sub.add_parser("state", help="State protocol commands", parents=[COMMON])
    state_sub = state.add_subparsers(dest="action", required=True)
    s = state_sub.add_parser("show", help="Show the sealed state document", parents=[COMMON])
    s.set_defaults(func=cmd_state_show)
    s = state_sub.add_parser("verify", help="Verify state integrity", parents=[COMMON])
    s.add_argument("--deep", action="store_true")
    s.set_defaults(func=cmd_state_verify)
    s = state_sub.add_parser("lock", help="Lock state to current file hashes", parents=[COMMON])
    s.add_argument("--reason", required=True)
    s.add_argument("--path", action="append", default=[], help="File or directory (repeatable)")
    s.add_argument("--approval", default=None)
    s.set_defaults(func=cmd_state_lock)
    s = state_sub.add_parser("unlock", help="Unlock state", parents=[COMMON])
    s.add_argument("--reason", required=True)
    s.add_argument("--approval", default=None)
    s.set_defaults(func=cmd_state_unlock)
    s = state_sub.add_parser("sync", help="Synchronise state with memory store", parents=[COMMON])
    s.add_argument("--reason", default="synchronise state with memory store")
    s.set_defaults(func=cmd_state_sync)
    s = state_sub.add_parser("diff", help="Diff state versions", parents=[COMMON])
    s.add_argument("--from", dest="from_version", type=int, default=None)
    s.add_argument("--to", dest="to_version", type=int, default=None)
    s.set_defaults(func=cmd_state_diff)
    s = state_sub.add_parser("history", help="List state versions", parents=[COMMON])
    s.set_defaults(func=cmd_state_history)
    s = state_sub.add_parser("rollback", help="Roll state back", parents=[COMMON])
    s.add_argument("--to", type=int, required=True)
    s.add_argument("--reason", required=True)
    s.add_argument("--approval", default=None)
    s.set_defaults(func=cmd_state_rollback)
    s = state_sub.add_parser("export", help="Export the state document", parents=[COMMON])
    s.add_argument("file")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_state_export)
    s = state_sub.add_parser("import", help="Import a state document", parents=[COMMON])
    s.add_argument("file")
    s.add_argument("--reason", required=True)
    s.add_argument("--approval", default=None)
    s.set_defaults(func=cmd_state_import)
    s = state_sub.add_parser("add-agent", help="Register an agent in state", parents=[COMMON])
    s.add_argument("--agent", required=True)
    s.add_argument("--role", required=True)
    s.set_defaults(func=cmd_state_add_agent)
    s = state_sub.add_parser("add-constraint", help="Add an active constraint", parents=[COMMON])
    s.add_argument("--text", required=True)
    s.add_argument("--severity", choices=["info", "warn", "error"], default="warn")
    s.set_defaults(func=cmd_state_add_constraint)

    # memory
    memory = sub.add_parser("memory", help="Memory firewall commands", parents=[COMMON])
    memory_sub = memory.add_subparsers(dest="action", required=True)
    m = memory_sub.add_parser("propose", help="Propose a memory", parents=[COMMON])
    m.add_argument("--content", default=None)
    m.add_argument("--file", default=None)
    m.add_argument("--subject", default=None)
    m.add_argument("--parent", action="append", default=[])
    m.add_argument("--workflow", default=None)
    m.add_argument("--source", default=None, help="JSON source object")
    m.add_argument("--evidence", action="append", default=[], help="JSON evidence object/array")
    m.add_argument("--evidence-url", action="append", default=[])
    m.add_argument("--evidence-declaration", action="append", default=[])
    m.set_defaults(func=cmd_memory_propose)
    m = memory_sub.add_parser("validate", help="Validate a transaction or memory", parents=[COMMON])
    m.add_argument("id")
    m.set_defaults(func=cmd_memory_validate)
    m = memory_sub.add_parser("commit", help="Commit a validated memory transaction", parents=[COMMON])
    m.add_argument("id")
    m.set_defaults(func=cmd_memory_commit)
    m = memory_sub.add_parser("promote", help="Promote a memory", parents=[COMMON])
    m.add_argument("id")
    m.add_argument("--to", choices=["VERIFIED", "HUMAN_APPROVED"], required=True)
    m.add_argument("--reason", default="")
    m.add_argument("--approval", default=None)
    m.set_defaults(func=cmd_memory_promote)
    m = memory_sub.add_parser("revoke", help="Revoke a memory", parents=[COMMON])
    m.add_argument("id")
    m.add_argument("--reason", required=True)
    m.set_defaults(func=cmd_memory_revoke)
    m = memory_sub.add_parser("rollback", help="Roll a memory back", parents=[COMMON])
    m.add_argument("id")
    m.add_argument("--to", type=int, required=True)
    m.add_argument("--reason", required=True)
    m.set_defaults(func=cmd_memory_rollback)
    m = memory_sub.add_parser("show", help="Show a memory", parents=[COMMON])
    m.add_argument("id")
    m.set_defaults(func=cmd_memory_show)
    m = memory_sub.add_parser("history", help="Memory version history", parents=[COMMON])
    m.add_argument("id")
    m.set_defaults(func=cmd_memory_history)
    m = memory_sub.add_parser("list", help="List memories", parents=[COMMON])
    m.add_argument("--trust", default=None)
    m.add_argument("--subject", default=None)
    m.add_argument("--quarantined", action=argparse.BooleanOptionalAction, default=None)
    m.add_argument("--needs-revalidation", action=argparse.BooleanOptionalAction, default=None)
    m.add_argument("--limit", type=int, default=100)
    m.set_defaults(func=cmd_memory_list)
    m = memory_sub.add_parser("consume", help="Record trusted use of a memory", parents=[COMMON])
    m.add_argument("id")
    m.add_argument("--decision", default=None)
    m.add_argument("--file", action="append", default=[])
    m.set_defaults(func=cmd_memory_consume)
    m = memory_sub.add_parser("impact", help="Impact report for a memory", parents=[COMMON])
    m.add_argument("id")
    m.set_defaults(func=cmd_memory_impact)
    m = memory_sub.add_parser("needs-revalidation", help="List memories needing review", parents=[COMMON])
    m.set_defaults(func=cmd_memory_needs_revalidation)

    # transactions
    tx = sub.add_parser("tx", help="Two-phase transaction inspection", parents=[COMMON])
    tx_sub = tx.add_subparsers(dest="action", required=True)
    t = tx_sub.add_parser("list", help="List transactions", parents=[COMMON])
    t.add_argument("--status", default=None)
    t.add_argument("--limit", type=int, default=50)
    t.set_defaults(func=cmd_tx_list)
    t = tx_sub.add_parser("show", help="Show a transaction", parents=[COMMON])
    t.add_argument("id")
    t.set_defaults(func=cmd_tx_show)
    t = tx_sub.add_parser("reject", help="Reject a transaction", parents=[COMMON])
    t.add_argument("id")
    t.add_argument("--reason", required=True)
    t.set_defaults(func=cmd_tx_reject)
    t = tx_sub.add_parser("cancel", help="Cancel a transaction", parents=[COMMON])
    t.add_argument("id")
    t.add_argument("--reason", default="")
    t.set_defaults(func=cmd_tx_cancel)

    # approvals
    approvals = sub.add_parser("approvals", help="Human approval gate", parents=[COMMON])
    ap_sub = approvals.add_subparsers(dest="action", required=True)
    a = ap_sub.add_parser("list", help="List approvals", parents=[COMMON])
    a.add_argument("--status", default=None)
    a.add_argument("--limit", type=int, default=50)
    a.set_defaults(func=cmd_approval_list)
    a = ap_sub.add_parser("show", help="Show an approval", parents=[COMMON])
    a.add_argument("id")
    a.set_defaults(func=cmd_approval_show)
    a = ap_sub.add_parser("approve", help="Approve as a human", parents=[COMMON])
    a.add_argument("id")
    a.add_argument("--reason", default="")
    a.set_defaults(func=cmd_approval_approve)
    a = ap_sub.add_parser("reject", help="Reject as a human", parents=[COMMON])
    a.add_argument("id")
    a.add_argument("--reason", default="")
    a.set_defaults(func=cmd_approval_reject)
    a = ap_sub.add_parser("revoke", help="Revoke as a human", parents=[COMMON])
    a.add_argument("id")
    a.add_argument("--reason", required=True)
    a.set_defaults(func=cmd_approval_revoke)

    # Alias: prompt uses singular "approval".
    approval = sub.add_parser("approval", help="Human approval gate (alias)", parents=[COMMON])
    ap_sub2 = approval.add_subparsers(dest="action", required=True)
    b = ap_sub2.add_parser("list", help="List approvals", parents=[COMMON])
    b.add_argument("--status", default=None)
    b.add_argument("--limit", type=int, default=50)
    b.set_defaults(func=cmd_approval_list)
    b = ap_sub2.add_parser("show", help="Show an approval", parents=[COMMON])
    b.add_argument("id")
    b.set_defaults(func=cmd_approval_show)
    b = ap_sub2.add_parser("approve", help="Approve as a human", parents=[COMMON])
    b.add_argument("id")
    b.add_argument("--reason", default="")
    b.set_defaults(func=cmd_approval_approve)
    b = ap_sub2.add_parser("reject", help="Reject as a human", parents=[COMMON])
    b.add_argument("id")
    b.add_argument("--reason", default="")
    b.set_defaults(func=cmd_approval_reject)
    b = ap_sub2.add_parser("revoke", help="Revoke as a human", parents=[COMMON])
    b.add_argument("id")
    b.add_argument("--reason", required=True)
    b.set_defaults(func=cmd_approval_revoke)

    # audit
    audit = sub.add_parser("audit", help="Tamper-evident audit log", parents=[COMMON])
    au_sub = audit.add_subparsers(dest="action", required=True)
    a = au_sub.add_parser("verify", help="Verify the hash chain", parents=[COMMON])
    a.add_argument("--no-signatures", action="store_true")
    a.set_defaults(func=cmd_audit_verify)
    a = au_sub.add_parser("log", help="Show audit events", parents=[COMMON])
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--type", default=None)
    a.add_argument("--resource", default=None)
    a.add_argument("--workflow", default=None)
    a.set_defaults(func=cmd_audit_log)
    a = au_sub.add_parser("export", help="Export JSONL", parents=[COMMON])
    a.add_argument("file")
    a.add_argument("--no-signatures", action="store_true")
    a.set_defaults(func=cmd_audit_export)
    a = au_sub.add_parser("sign", help="Sign unsigned events", parents=[COMMON])
    a.add_argument("--key-id", default=None)
    a.set_defaults(func=cmd_audit_sign)
    a = au_sub.add_parser("head", help="Show audit head", parents=[COMMON])
    a.set_defaults(func=cmd_audit_head)

    # workflow
    workflow = sub.add_parser("workflow", help="Workflow monitoring", parents=[COMMON])
    wf_sub = workflow.add_subparsers(dest="action", required=True)
    w = wf_sub.add_parser("start", help="Start a monitored workflow", parents=[COMMON])
    w.add_argument("--id", default=None)
    w.add_argument("--name", default=None)
    w.add_argument("--budget", default=None, help="JSON budget overrides")
    w.set_defaults(func=cmd_workflow_start)
    w = wf_sub.add_parser("list", help="List workflows", parents=[COMMON])
    w.add_argument("--status", default=None)
    w.add_argument("--limit", type=int, default=50)
    w.set_defaults(func=cmd_workflow_list)
    w = wf_sub.add_parser("status", help="Workflow status", parents=[COMMON])
    w.add_argument("id")
    w.set_defaults(func=cmd_workflow_status)
    w = wf_sub.add_parser("record", help="Record a step", parents=[COMMON])
    w.add_argument("id")
    w.add_argument("--action", required=True)
    w.add_argument("--key", default=None)
    w.add_argument("--outcome", choices=["success", "failure", "blocked"], default="success")
    w.add_argument("--detail", default=None, help="JSON detail")
    w.add_argument("--tokens", type=int, default=None)
    w.add_argument("--cost", type=float, default=None)
    w.add_argument("--retries", type=int, default=0)
    w.add_argument("--handoff", default=None)
    w.set_defaults(func=cmd_workflow_record)
    w = wf_sub.add_parser("events", help="List workflow events", parents=[COMMON])
    w.add_argument("id")
    w.add_argument("--limit", type=int, default=200)
    w.set_defaults(func=cmd_workflow_events)
    w = wf_sub.add_parser("pause", help="Pause a workflow", parents=[COMMON])
    w.add_argument("id")
    w.add_argument("--reason", required=True)
    w.set_defaults(func=cmd_workflow_pause)
    w = wf_sub.add_parser("resume", help="Resume a paused workflow", parents=[COMMON])
    w.add_argument("id")
    w.add_argument("--approval", default=None)
    w.set_defaults(func=cmd_workflow_resume)
    w = wf_sub.add_parser("record-tool", help="Record a tool call", parents=[COMMON])
    w.add_argument("id")
    w.add_argument("--tool", required=True)
    w.add_argument("--request", required=True, help="JSON")
    w.add_argument("--response", required=True, help="JSON")
    w.add_argument("--status", default="success")
    w.add_argument("--live", action="store_true")
    w.add_argument("--lease", default=None, help="Capability lease charged for this tool call")
    w.set_defaults(func=cmd_workflow_record_tool)

    # replay
    replay = sub.add_parser("replay", help="Recorded-only replay", parents=[COMMON])
    rp_sub = replay.add_subparsers(dest="action", required=True)
    r = rp_sub.add_parser("run", help="Replay a workflow", parents=[COMMON])
    r.add_argument("id")
    r.add_argument("--mode", default="recorded")
    r.set_defaults(func=cmd_replay_run)
    r = rp_sub.add_parser("timeline", help="Replay timeline", parents=[COMMON])
    r.add_argument("id")
    r.set_defaults(func=cmd_replay_timeline)
    r = rp_sub.add_parser("compare", help="Compare two workflows", parents=[COMMON])
    r.add_argument("left")
    r.add_argument("right")
    r.set_defaults(func=cmd_replay_compare)
    r = rp_sub.add_parser("runs", help="List replay runs", parents=[COMMON])
    r.add_argument("--workflow", default=None)
    r.set_defaults(func=cmd_replay_runs)

    # graph
    graph = sub.add_parser("graph", help="Dependency graph", parents=[COMMON])
    graph_sub = graph.add_subparsers(dest="action", required=True)
    g = graph_sub.add_parser("show", help="Show a node", parents=[COMMON])
    g.add_argument("id")
    g.set_defaults(func=cmd_graph_show)
    g = graph_sub.add_parser("tree", help="Render a dependency tree", parents=[COMMON])
    g.add_argument("id")
    g.add_argument("--depth", type=int, default=6)
    g.set_defaults(func=cmd_graph_tree)
    g = graph_sub.add_parser("impact", help="Impact report", parents=[COMMON])
    g.add_argument("id")
    g.set_defaults(func=cmd_memory_impact)

    # sandbox
    sandbox = sub.add_parser("sandbox", help="OS-level sandbox (human/administrator)", parents=[COMMON])
    sb_sub = sandbox.add_subparsers(dest="action", required=True)
    s = sb_sub.add_parser("doctor", help="Detect and probe sandbox capabilities", parents=[COMMON])
    s.add_argument("--profile", default=None)
    s.add_argument("--policy", default=None)
    s.add_argument("--identity", default=None)
    s.set_defaults(func=cmd_sandbox_doctor)
    s = sb_sub.add_parser("plan", help="Show the enforcement plan without launching", parents=[COMMON])
    s.add_argument("--profile", default=None)
    s.add_argument("--policy", default=None)
    s.add_argument("--allow-unrestricted-network", action="store_true")
    s.add_argument("--lease", default=None, help="Capability lease covering sandbox.run")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_sandbox_plan)
    s = sb_sub.add_parser("run", help="Launch a command inside the sandbox", parents=[COMMON])
    s.add_argument("--profile", default=None)
    s.add_argument("--policy", default=None)
    s.add_argument("--allow-unrestricted-network", action="store_true")
    s.add_argument("--lease", default=None, help="Capability lease covering sandbox.run")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_sandbox_run)
    s = sb_sub.add_parser("runs", help="List sandbox runs", parents=[COMMON])
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_sandbox_runs)
    s = sb_sub.add_parser("identity", help="Inspect or create the sandbox identity", parents=[COMMON])
    ident_sub = s.add_subparsers(dest="ident_action", required=True)
    i = ident_sub.add_parser("show", help="Show the identity", parents=[COMMON])
    i.add_argument("--name", default=None)
    i.set_defaults(func=cmd_sandbox_identity, action="show")
    i = ident_sub.add_parser("ensure", help="Create the identity (root)", parents=[COMMON])
    i.add_argument("--name", default=None)
    i.add_argument("--uid", type=int, default=None)
    i.set_defaults(func=cmd_sandbox_identity, action="ensure")

    # agent identities
    agent = sub.add_parser("agent", help="Agent identities (human/administrator)", parents=[COMMON])
    ag_sub = agent.add_subparsers(dest="agent_action", required=True)
    a = ag_sub.add_parser("register", help="Register a durable agent identity", parents=[COMMON])
    a.add_argument("name")
    a.add_argument("--owner", default=None)
    a.add_argument("--os-user", default=None)
    a.add_argument("--os-uid", type=int, default=None)
    a.set_defaults(func=cmd_agent)
    a = ag_sub.add_parser("list", help="List agent identities", parents=[COMMON])
    a.add_argument("--status", choices=["active", "disabled"], default=None)
    a.set_defaults(func=cmd_agent)
    a = ag_sub.add_parser("show", help="Show an agent identity", parents=[COMMON])
    a.add_argument("identifier")
    a.set_defaults(func=cmd_agent)
    a = ag_sub.add_parser("disable", help="Disable an agent and revoke its leases", parents=[COMMON])
    a.add_argument("identifier")
    a.add_argument("--reason", default="")
    a.set_defaults(func=cmd_agent)

    # capability leases
    capability = sub.add_parser("capability", help="Capability leases (human/administrator)", parents=[COMMON])
    cap_sub = capability.add_subparsers(dest="capability_action", required=True)

    def _lease_arguments(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--agent", required=True)
        parser.add_argument("--operations", action="append", default=None,
                            help="Comma-separated operations, e.g. sandbox.run,tool.call")
        parser.add_argument("--read", action="append", default=None, help="Read scope (repeatable)")
        parser.add_argument("--write", action="append", default=None, help="Write scope (repeatable)")
        parser.add_argument("--network", action="append", default=None, help="host:port destination")
        parser.add_argument("--cpu-seconds", type=int, default=None)
        parser.add_argument("--cpu-percent", type=int, default=None)
        parser.add_argument("--memory-mb", type=int, default=None)
        parser.add_argument("--storage-mb", type=int, default=None)
        parser.add_argument("--pids", type=int, default=None)
        parser.add_argument("--timeout-seconds", type=int, default=None)
        parser.add_argument("--file-size-mb", type=int, default=None)
        parser.add_argument("--open-files", type=int, default=None)
        parser.add_argument("--tool-budget", type=int, default=None)
        parser.add_argument("--ttl-minutes", type=float, default=None)

    c = cap_sub.add_parser("issue", help="Issue a lease to an agent", parents=[COMMON])
    _lease_arguments(c)
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("delegate", help="Delegate a strictly narrower lease", parents=[COMMON])
    c.add_argument("parent")
    _lease_arguments(c)
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("list", help="List capability leases", parents=[COMMON])
    c.add_argument("--agent", default=None)
    c.add_argument("--status", choices=["active", "revoked", "expired", "exhausted"], default=None)
    c.add_argument("--limit", type=int, default=100)
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("show", help="Show a capability lease", parents=[COMMON])
    c.add_argument("lease")
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("verify", help="Verify a lease against an operation", parents=[COMMON])
    c.add_argument("lease")
    c.add_argument("--operation", default=None)
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("consume", help="Atomically spend tool-call budget", parents=[COMMON])
    c.add_argument("lease")
    c.add_argument("--operation", required=True)
    c.add_argument("--amount", type=int, default=1)
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("revoke", help="Revoke a lease and terminate its runs", parents=[COMMON])
    c.add_argument("lease")
    c.add_argument("--reason", required=True)
    c.add_argument("--no-cascade", action="store_true")
    c.set_defaults(func=cmd_capability)
    c = cap_sub.add_parser("runs", help="List agent runs bound to leases", parents=[COMMON])
    c.add_argument("--lease", default=None)
    c.add_argument("--agent", default=None)
    c.add_argument("--status", default=None)
    c.add_argument("--limit", type=int, default=100)
    c.set_defaults(func=cmd_capability)

    # emergency controls
    emergency = sub.add_parser("emergency", help="Lockdown and process termination", parents=[COMMON])
    em_sub = emergency.add_subparsers(dest="emergency_action", required=True)
    e = em_sub.add_parser("status", help="Show lockdown and lease state", parents=[COMMON])
    e.set_defaults(func=cmd_emergency)
    e = em_sub.add_parser("lockdown", help="Deny every agent lease (human only)", parents=[COMMON])
    e.add_argument("--reason", required=True)
    e.set_defaults(func=cmd_emergency)
    e = em_sub.add_parser("unlock", help="Release the lockdown (human only)", parents=[COMMON])
    e.add_argument("--reason", default="")
    e.set_defaults(func=cmd_emergency)
    e = em_sub.add_parser("kill", help="Terminate running agent processes", parents=[COMMON])
    e.add_argument("--lease", default=None)
    e.add_argument("--agent", default=None)
    e.add_argument("--all", action="store_true")
    e.add_argument("--reason", default="operator request")
    e.set_defaults(func=cmd_emergency)

    # demo
    demo = sub.add_parser("demo", help="Run the offline three-agent demonstration", parents=[COMMON])
    demo.add_argument("--directory", default=None, help="Project directory (default: temp)")
    demo.add_argument("--keep", action="store_true", help="Keep the demo project")
    demo.set_defaults(func=cmd_demo)

    # mcp
    mcp = sub.add_parser("mcp", help="Run the MCP server (stdio)", parents=[COMMON])
    mcp.add_argument("--readonly", action="store_true")
    mcp.set_defaults(func=cmd_mcp)

    return parser


def _error_print(exc: AgentVaultError, json_mode: bool) -> None:
    if json_mode:
        print(json.dumps(exc.to_dict(), indent=2, sort_keys=True))
        return
    print(f"error: {exc.message}", file=sys.stderr)
    if exc.hint:
        print(f"hint : {exc.hint}", file=sys.stderr)
    if exc.details and env_flag("DEBUG"):
        print(json.dumps(exc.details, indent=2, sort_keys=True, default=str), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ctx = Context(args)
    try:
        return int(args.func(ctx))
    except AgentVaultError as exc:
        _error_print(exc, ctx.json)
        return exc.exit_code
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover - defensive boundary
        if env_flag("DEBUG"):
            raise
        print(f"internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("set AGENTVAULT_DEBUG=1 for a traceback", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
