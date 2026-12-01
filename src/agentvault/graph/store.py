"""Dependency graph over nodes and edges stored in SQLite.

Deliberately simple: adjacency queries and breadth-first impact analysis, with
no graph database dependency. AgentVault never deletes files or reverses
external operations based on this graph; it only reports impact and flags
dependent memory for revalidation.
"""

from __future__ import annotations

import json
from typing import Any, Iterable

from ..storage.db import Database
from ..util.ids import new_id
from ..util.time import now_iso

RELATIONS = {
    "created_by",
    "derived_from",
    "consumed_by",
    "informs",
    "modifies",
    "approved_by",
    "handoff_to",
    "revoked_due_to",
}


def node_id(kind: str, value: str) -> str:
    if kind == "file":
        return f"file:{value}"
    return value


def ensure_node(
    conn: Any,
    identifier: str,
    *,
    kind: str,
    label: str,
    meta: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO nodes(id, kind, label, meta, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(id) DO NOTHING
        """,
        (identifier, kind, label[:500], json.dumps(meta or {}, sort_keys=True), now_iso()),
    )


def add_edge(
    conn: Any,
    src: str,
    dst: str,
    relation: str,
    *,
    meta: dict[str, Any] | None = None,
) -> None:
    if relation not in RELATIONS:
        raise ValueError(f"unknown graph relation: {relation}")
    ensure_node(conn, src, kind=_infer_kind(src), label=src)
    ensure_node(conn, dst, kind=_infer_kind(dst), label=dst)
    conn.execute(
        """
        INSERT OR IGNORE INTO edges(src, dst, relation, meta, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (src, dst, relation, json.dumps(meta or {}, sort_keys=True), now_iso()),
    )


def _infer_kind(identifier: str) -> str:
    if identifier.startswith("agent:"):
        return "agent"
    if identifier.startswith("human:"):
        return "human"
    if identifier.startswith("file:"):
        return "file"
    if identifier.startswith("mem_"):
        return "memory"
    if identifier.startswith("dec_"):
        return "decision"
    if identifier.startswith("wf_"):
        return "workflow"
    if identifier.startswith("tx_"):
        return "transaction"
    if identifier.startswith("apr_"):
        return "approval"
    return "resource"


def record_memory_created(
    conn: Any,
    *,
    memory_id: str,
    subject: str,
    actor: str,
    parent_refs: Iterable[str],
    content_hash: str,
) -> None:
    ensure_node(
        conn,
        memory_id,
        kind="memory",
        label=subject,
        meta={"content_hash": content_hash, "trust": "UNTRUSTED"},
    )
    add_edge(conn, memory_id, actor, "created_by")
    for parent in parent_refs:
        add_edge(conn, memory_id, parent, "derived_from")


def record_consumption(
    conn: Any,
    *,
    memory_id: str,
    agent: str,
    decision_summary: str | None = None,
    files: Iterable[str] = (),
) -> dict[str, str]:
    add_edge(conn, memory_id, agent, "consumed_by")
    result = {"agent": agent, "decision": "", "files": []}
    if decision_summary:
        decision_id = new_id("dec")
        ensure_node(
            conn,
            decision_id,
            kind="decision",
            label=decision_summary[:500],
            meta={"agent": agent},
        )
        add_edge(conn, memory_id, decision_id, "informs")
        result["decision"] = decision_id
        for path in files:
            file_node = node_id("file", path)
            ensure_node(conn, file_node, kind="file", label=path)
            add_edge(conn, decision_id, file_node, "modifies")
            result["files"].append(file_node)
    return result


class GraphEngine:
    def __init__(self, db: Database) -> None:
        self.db = db

    def _node(self, conn: Any, identifier: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM nodes WHERE id = ?", (identifier,)).fetchone()
        if not row:
            return None
        record = dict(row)
        record["meta"] = json.loads(record["meta"]) if record["meta"] else {}
        return record

    def edges_from(self, identifier: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                """
                SELECT e.src, e.dst, e.relation, e.meta, n.kind AS dst_kind, n.label AS dst_label
                FROM edges e LEFT JOIN nodes n ON n.id = e.dst
                WHERE e.src = ? ORDER BY e.relation, e.dst
                """,
                (identifier,),
            ).fetchall()
        return [dict(row) for row in rows]

    def edges_to(self, identifier: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                """
                SELECT e.src, e.dst, e.relation, e.meta, n.kind AS src_kind, n.label AS src_label
                FROM edges e LEFT JOIN nodes n ON n.id = e.src
                WHERE e.dst = ? ORDER BY e.relation, e.src
                """,
                (identifier,),
            ).fetchall()
        return [dict(row) for row in rows]

    def impact(self, identifier: str, *, max_depth: int = 12) -> dict[str, Any]:
        """Forward BFS: everything that inherited or acted on this resource."""

        visited: set[str] = set()
        queue: list[tuple[str, int, str]] = [(identifier, 0, "")]
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        affected = {"memories": set(), "agents": set(), "decisions": set(), "files": set()}
        truncated = False
        with self.db.read() as conn:
            while queue:
                current, depth, via = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                node = self._node(conn, current)
                if node:
                    nodes.append({**node, "depth": depth, "via": via})
                    kind = node["kind"]
                    if kind == "memory" and current != identifier:
                        affected["memories"].add(current)
                    elif kind == "agent":
                        affected["agents"].add(current)
                    elif kind == "decision":
                        affected["decisions"].add(current)
                    elif kind == "file":
                        affected["files"].add(node["label"])
                if depth >= max_depth:
                    truncated = True
                    continue
                rows = conn.execute(
                    "SELECT src, dst, relation FROM edges WHERE src = ? ORDER BY relation, dst",
                    (current,),
                ).fetchall()
                for row in rows:
                    edge = {"src": row["src"], "dst": row["dst"], "relation": row["relation"]}
                    if edge not in edges:
                        edges.append(edge)
                    queue.append((row["dst"], depth + 1, row["relation"]))
        root = self.get(identifier)
        return {
            "root": root or {"id": identifier, "kind": _infer_kind(identifier), "label": identifier},
            "nodes": nodes,
            "edges": edges,
            "affected": {
                "memories": sorted(affected["memories"]),
                "agents": sorted(affected["agents"]),
                "decisions": sorted(affected["decisions"]),
                "files": sorted(affected["files"]),
            },
            "truncated": truncated,
        }

    def get(self, identifier: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            return self._node(conn, identifier)

    def mark_for_revalidation(self, identifiers: Iterable[str]) -> int:
        ids = [item for item in identifiers if item]
        if not ids:
            return 0
        placeholders = ",".join("?" for _ in ids)
        with self.db.transaction() as conn:
            cursor = conn.execute(
                f"UPDATE memories SET needs_revalidation = 1 WHERE id IN ({placeholders})",
                tuple(ids),
            )
            return cursor.rowcount

    def render_tree(self, identifier: str, *, max_depth: int = 6, max_branches: int = 25) -> list[str]:
        with self.db.read() as conn:
            lines: list[str] = []

            def walk(node: str, prefix: str, depth: int, seen: set[str]) -> None:
                node_data = self._node(conn, node)
                label = node_data["label"] if node_data else node
                kind = node_data["kind"] if node_data else _infer_kind(node)
                lines.append(f"{prefix}{kind}:{node}  {label[:60]}")
                if node in seen or depth >= max_depth:
                    return
                seen = seen | {node}
                rows = conn.execute(
                    "SELECT dst, relation FROM edges WHERE src = ? ORDER BY relation, dst LIMIT ?",
                    (node, max_branches),
                ).fetchall()
                for index, row in enumerate(rows):
                    last = index == len(rows) - 1
                    branch = "\\-- " if last else "|-- "
                    continuation = "    " if last else "|   "
                    lines.append(f"{prefix}{branch}{row['relation']} ->")
                    walk(row["dst"], prefix + continuation, depth + 1, seen)

            walk(identifier, "", 0, set())
        return lines
