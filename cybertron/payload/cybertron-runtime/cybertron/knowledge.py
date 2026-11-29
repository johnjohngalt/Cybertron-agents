"""Cross-run architecture memory stored under ``.cybertron/knowledge/``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .access import hard_denied
from .authority import denied_for_reviewer

KNOWLEDGE_DIR = ".cybertron/knowledge"
PRIORITY_DOCS = ("index.md", "architecture.md", "decisions.md")


def read_knowledge_summary(project: Path, *, max_chars: int = 4000) -> dict[str, Any]:
    """Read safe, bounded excerpts from ``.cybertron/knowledge/**``."""
    root = Path(project).resolve()
    knowledge_dir = root / ".cybertron" / "knowledge"
    if not knowledge_dir.exists() or knowledge_dir.is_symlink() or not knowledge_dir.is_dir():
        return {"dir": KNOWLEDGE_DIR, "exists": False, "files": [], "index_excerpt": "", "entries": []}

    candidates: list[Path] = []
    for path in sorted(knowledge_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        # Reject symlinks anywhere along the subpath.
        if any(parent.is_symlink() for parent in path.parents if parent != root and root in parent.parents):
            continue
        rel = path.relative_to(root).as_posix()
        if hard_denied(rel) or denied_for_reviewer(rel):
            continue
        if path.suffix.lower() not in {".md", ".txt", ".json"}:
            continue
        candidates.append(path)

    def sort_key(path: Path) -> tuple[int, str]:
        rel_k = path.relative_to(knowledge_dir).as_posix()
        if rel_k in PRIORITY_DOCS:
            return (PRIORITY_DOCS.index(rel_k), rel_k)
        return (len(PRIORITY_DOCS), rel_k)

    candidates.sort(key=sort_key)
    files = [path.relative_to(root).as_posix() for path in candidates]
    entries: list[dict[str, str]] = []
    remaining = max_chars
    index_excerpt = ""
    for path in candidates:
        if remaining <= 0:
            break
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw or len(raw) > 256_000:
            continue
        text = raw.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        rel = path.relative_to(root).as_posix()
        excerpt = text[: min(remaining, 1500)]
        if len(text) > len(excerpt):
            excerpt += "\n...[truncated]"
        if path.relative_to(knowledge_dir).as_posix() == "index.md":
            index_excerpt = excerpt
        entries.append({"path": rel, "excerpt": excerpt})
        remaining -= len(excerpt)
    return {
        "dir": KNOWLEDGE_DIR,
        "exists": True,
        "files": files,
        "index_excerpt": index_excerpt,
        "entries": entries,
    }
