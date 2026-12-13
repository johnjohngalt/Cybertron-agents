"""M3 scheduling decisions and local rework boundaries.

These functions do not dispatch agents or accept evidence. The host bridge
must enforce their decisions against its event ledger before starting work.
"""

from __future__ import annotations

import sys
from fnmatch import fnmatchcase

from .graph import PlanGraph, PlanNode


def _normalize_scope_path(pattern: str, *, case_insensitive: bool) -> str:
    """Normalize path separators, leading ./, redundant //, trailing /, and case."""
    norm = pattern.replace("\\", "/")
    while "//" in norm:
        norm = norm.replace("//", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if len(norm) > 1:
        norm = norm.rstrip("/")
    if not norm and pattern:
        norm = "."
    return norm.lower() if case_insensitive else norm


def _scope_candidates(pattern: str) -> tuple[str, ...]:
    """Expand /**/ globs to also match zero intermediate directories."""
    if "/**/" not in pattern:
        return (pattern,)
    collapsed = pattern
    while "/**/" in collapsed:
        collapsed = collapsed.replace("/**/", "/")
    return (pattern, collapsed)


def _patterns_overlap(a: str, b: str) -> bool:
    if a == b or a == "**" or b == "**":
        return True
    if (a == "/" and b.startswith("/")) or (b == "/" and a.startswith("/")):
        return True
    if a.endswith("/**") and (b == a[:-3] or b.startswith(a[:-3] + "/")):
        return True
    if b.endswith("/**") and (a == b[:-3] or a.startswith(b[:-3] + "/")):
        return True
    if "*" in a and ("*" in b or fnmatchcase(b, a)):
        return True
    if "*" in b and fnmatchcase(a, b):
        return True
    # A directory scope's ancestor may be written by the other node.
    if a.startswith(b + "/") or b.startswith(a + "/"):
        return True
    return False


def scopes_overlap(left: tuple[str, ...], right: tuple[str, ...], *,
                   case_insensitive: bool | None = None) -> bool:
    """Conservatively detect overlap between supported write-scope patterns."""
    if not left or not right:
        return False
    if case_insensitive is None:
        case_insensitive = sys.platform in ("darwin", "win32")
    norm_left = [_normalize_scope_path(item, case_insensitive=case_insensitive) for item in left]
    norm_right = [_normalize_scope_path(item, case_insensitive=case_insensitive) for item in right]
    for raw_a in norm_left:
        for raw_b in norm_right:
            for a in _scope_candidates(raw_a):
                for b in _scope_candidates(raw_b):
                    if _patterns_overlap(a, b):
                        return True
    return False


def _effective_write_scopes(node: PlanNode, graph: PlanGraph) -> tuple[str, ...]:
    """Return effective write scopes, treating danger-full-access empty tasks as writers."""
    scopes = (*node.write_scope, *node.external_scope)
    if scopes:
        return scopes
    if node.kind == "task" and graph.access_mode == "danger-full-access":
        return ("**",)
    return ()


def dispatchable(graph: PlanGraph, active_ids: tuple[str, ...], *, max_writers: int = 1,
                 eligible: set[str] | None = None) -> list[PlanNode]:
    """Return ready nodes that fit the active locks and writer budget."""
    if max_writers < 1 or max_writers > 4:
        raise ValueError("max_writers must be between 1 and 4")
    active = [graph.nodes[node_id] for node_id in active_ids]
    active_scopes = [_effective_write_scopes(node, graph) for node in active]
    writers = sum(bool(scopes) for scopes in active_scopes)
    selected: list[PlanNode] = []
    selected_scopes: list[tuple[str, ...]] = []
    for node in graph.ready_nodes():
        if eligible is not None and node.node_id not in eligible:
            continue
        node_scopes = _effective_write_scopes(node, graph)
        if not node_scopes:
            selected.append(node)
            continue
        if writers >= max_writers or any(scopes_overlap(node_scopes, other_scopes)
                                         for other_scopes in active_scopes + selected_scopes if other_scopes):
            continue
        selected.append(node)
        selected_scopes.append(node_scopes)
        writers += 1
    return selected


def affected_subgraph(graph: PlanGraph, root_id: str) -> tuple[str, ...]:
    """Return a rejected producer and only its transitive consumers."""
    if root_id not in graph.nodes:
        raise ValueError("unknown affected node")
    affected = {root_id}
    changed = True
    while changed:
        before = len(affected)
        affected.update(node.node_id for node in graph.nodes.values()
                        if any(dep in affected for dep in node.depends_on))
        changed = len(affected) != before
    return tuple(node_id for node_id in graph.nodes if node_id in affected)
