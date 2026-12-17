"""Git worktree isolation and MR/PR branch lifecycle for parallel writers."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .graph import PlanGraph

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class WorktreeError(RuntimeError):
    """Raised when a Git worktree operation fails."""


@dataclass(frozen=True)
class WorktreeInfo:
    worktree_path: Path
    branch: str
    base_branch: str
    base_sha: str


def _run_git(cwd: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or f"git exited {result.returncode}").strip()
        raise WorktreeError(detail)
    return result


def is_git_repo(project: Path) -> bool:
    """True when ``project`` is the root of a Git repository with at least one commit."""
    root = Path(project).resolve()
    if shutil.which("git") is None or not (root / ".git").exists():
        return False
    top = _run_git(root, ["rev-parse", "--show-toplevel"], check=False)
    if top.returncode != 0 or Path(top.stdout.strip()).resolve() != root:
        return False
    head = _run_git(root, ["rev-parse", "--verify", "HEAD"], check=False)
    return head.returncode == 0


def has_parallel_writers(graph: PlanGraph) -> bool:
    """True when at least two project write nodes have no dependency path between them."""
    writers = [node for node in graph.nodes.values() if node.write_scope and not node.external_scope]
    if len(writers) < 2:
        return False
    ancestors: dict[str, set[str]] = {}

    def collect_ancestors(node_id: str) -> set[str]:
        if node_id in ancestors:
            return ancestors[node_id]
        deps: set[str] = set()
        for dep in graph.nodes[node_id].depends_on:
            deps.add(dep)
            deps.update(collect_ancestors(dep))
        ancestors[node_id] = deps
        return deps

    for writer in writers:
        collect_ancestors(writer.node_id)

    for index, left in enumerate(writers):
        for right in writers[index + 1:]:
            if left.node_id not in ancestors[right.node_id] and right.node_id not in ancestors[left.node_id]:
                return True
    return False


def _sanitize_segment(value: str, fallback: str, *, disambiguate: bool = False) -> str:
    raw = value or ""
    cleaned = _SAFE_NAME_RE.sub("-", raw.strip()).strip("-.")
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "-")
    if cleaned.endswith(".lock"):
        cleaned = cleaned[:-5] + "-lock"
    cleaned = cleaned.strip("-.")
    base = cleaned or fallback
    if disambiguate:
        needs_hash = (cleaned != raw or len(cleaned) > 39 or any(ch.isupper() for ch in raw))
        if needs_hash:
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
            prefix = base[:39].rstrip("-.") or fallback[:39]
            return f"{prefix}-{digest}"[:48]
    return base[:48]


def create_worktree(project: Path, run_id: str, slug: str, node_id: str) -> WorktreeInfo:
    """Create a dedicated git worktree and branch from HEAD for one write node."""
    root = Path(project).resolve()
    if not is_git_repo(root):
        raise WorktreeError("project is not a Git repository with HEAD")
    base_sha = _run_git(root, ["rev-parse", "HEAD"]).stdout.strip()
    branch_res = _run_git(root, ["branch", "--show-current"], check=False)
    base_branch = branch_res.stdout.strip() or "HEAD"

    safe_slug = _sanitize_segment(slug, "run")
    safe_node = _sanitize_segment(node_id, "node", disambiguate=True)
    worktree_path = root / ".cybertron" / "worktrees" / run_id / safe_node
    if worktree_path.exists() or worktree_path.is_symlink():
        remove_worktree(root, worktree_path)
    worktree_path.parent.mkdir(parents=True, exist_ok=True)

    base_name = f"cybertron/{safe_slug}/{safe_node}"
    branch = base_name
    suffix = 2
    while _run_git(root, ["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], check=False).returncode == 0:
        branch = f"{base_name}-r{suffix}"
        suffix += 1

    _run_git(root, ["worktree", "add", "-b", branch, str(worktree_path), base_sha])
    return WorktreeInfo(
        worktree_path=worktree_path.resolve(),
        branch=branch,
        base_branch=base_branch,
        base_sha=base_sha,
    )


def commit_worktree_changes(worktree_path: Path, node_id: str, changed_paths: Iterable[str]) -> dict:
    """Stage only ``changed_paths`` and commit them onto the node's worktree branch."""
    wt = Path(worktree_path).resolve()
    paths = sorted(set(changed_paths))
    if not paths:
        raise WorktreeError("cannot commit empty worktree changes")
    _run_git(wt, ["add", "-A", "--", *paths])
    diff_stat = _run_git(wt, ["diff", "--cached", "--stat"], check=False).stdout.strip()
    _run_git(wt, [
        "-c", "user.name=Cybertron",
        "-c", "user.email=cybertron@local",
        "commit", "--no-verify", "-m", f"cybertron({node_id}): verified node changes",
    ])
    commit_sha = _run_git(wt, ["rev-parse", "HEAD"]).stdout.strip()
    return {
        "commit_sha": commit_sha,
        "diff_stat": diff_stat,
        "changed_paths": paths,
    }


def merge_worktree_branch(project: Path, branch: str, base_sha: str, changed_paths: Iterable[str],
                          *, base_branch: str | None = None) -> dict:
    """Merge ``branch`` into the main workspace; abort cleanly without dirtying on conflict."""
    root = Path(project).resolve()
    if base_branch and base_branch != "HEAD":
        current_branch = _run_git(root, ["branch", "--show-current"], check=False).stdout.strip()
        if current_branch and current_branch != base_branch:
            return {
                "status": "conflict",
                "branch": branch,
                "base_sha": base_sha,
                "conflicting_paths": sorted(set(changed_paths)),
                "reason": f"main workspace is on {current_branch!r}, expected {base_branch!r}",
            }
    paths = sorted(set(changed_paths))
    if paths:
        dirty = _run_git(root, ["status", "--porcelain", "--", *paths], check=False).stdout.strip()
        if dirty:
            return {
                "status": "conflict",
                "branch": branch,
                "base_sha": base_sha,
                "conflicting_paths": paths,
                "reason": "main workspace has uncommitted changes overlapping branch paths",
            }
    merge_res = _run_git(root, [
        "-c", "user.name=Cybertron",
        "-c", "user.email=cybertron@local",
        "merge", "--no-ff", "--no-edit", branch,
    ], check=False)
    if merge_res.returncode == 0:
        merge_commit = _run_git(root, ["rev-parse", "HEAD"]).stdout.strip()
        return {
            "status": "merged",
            "branch": branch,
            "base_sha": base_sha,
            "merge_commit": merge_commit,
        }
    unmerged = _run_git(root, ["diff", "--name-only", "--diff-filter=U"], check=False).stdout.splitlines()
    _run_git(root, ["merge", "--abort"], check=False)
    detail = (merge_res.stderr or merge_res.stdout or "merge conflict").strip()[:1000]
    return {
        "status": "conflict",
        "branch": branch,
        "base_sha": base_sha,
        "conflicting_paths": sorted(set(unmerged)) or paths,
        "reason": detail,
    }


def remove_worktree(project: Path, worktree_path: Path, *, branch: str | None = None,
                    delete_branch: bool = False) -> None:
    """Remove a worktree directory cleanly and optionally delete its branch."""
    root = Path(project).resolve()
    wt = Path(worktree_path)
    if wt.exists() or wt.is_symlink():
        res = _run_git(root, ["worktree", "remove", "--force", str(wt)], check=False)
        if res.returncode != 0 and (wt.exists() or wt.is_symlink()):
            if wt.is_symlink():
                wt.unlink()
            else:
                shutil.rmtree(wt, ignore_errors=True)
            _run_git(root, ["worktree", "prune"], check=False)
        parent = wt.parent
        if parent.is_dir() and not any(parent.iterdir()):
            try:
                parent.rmdir()
            except OSError:
                pass
    if delete_branch and branch:
        _run_git(root, ["branch", "-D", branch], check=False)
