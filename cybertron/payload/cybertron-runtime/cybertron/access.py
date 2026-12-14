"""Access modes and human-readable run folder names.

Three modes mirror the host permission model:

* ``read-only``: no writes at all.
* ``workspace-write``: writes stay inside the project and inside the node scope.
* ``danger-full-access``: the user explicitly authorized writes anywhere, including
  paths outside the project.  Hard-denied configuration and run-state paths still
  remain off limits.
"""

from __future__ import annotations

import re
import sys
import unicodedata
from pathlib import Path

ACCESS_MODES = ("read-only", "workspace-write", "danger-full-access")
DEFAULT_ACCESS_MODE = "workspace-write"
HOST_STATE_DIRECTORIES = ("runs", "templates", "worktrees", "milestones")

_HARD_PARTS = {".git", ".cybertron/runs", ".opencode", "opencode.jsonc"}
_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$")


def normalize_access_mode(value: str | None) -> str:
    if value is None:
        return DEFAULT_ACCESS_MODE
    if value not in ACCESS_MODES:
        raise ValueError("access_mode must be read-only, workspace-write, or danger-full-access")
    return value


def is_external_scope(scope: str) -> bool:
    return scope.startswith(("/", "~")) or scope == ".." or scope.startswith("../")


def fs_is_case_insensitive() -> bool:
    """True where the default filesystem folds path case.

    Matches ``scheduler_v6.scopes_overlap``: macOS and Windows. A Linux file
    literally named ``.GIT`` is not repository metadata.
    """
    return sys.platform in {"darwin", "win32"}


def fold_path_part(part: str) -> str:
    return part.casefold() if fs_is_case_insensitive() else part


def hard_denied(scope: str) -> bool:
    """Reject generated config, VCS metadata, and run state in every mode."""
    parts = [fold_path_part(part) for part in scope.replace("\\", "/").split("/") if part]
    protected = {fold_path_part(name) for name in (".git", ".opencode", "opencode.jsonc")}
    if any(part in protected for part in parts):
        return True
    if parts[-2:] == [fold_path_part("cybertron"), fold_path_part("registry.py")]:
        return True
    state_names = {fold_path_part(name) for name in (*HOST_STATE_DIRECTORIES, "project.json")}
    cybertron = fold_path_part(".cybertron")
    return any(parts[index] == cybertron and parts[index + 1] in state_names
               for index in range(len(parts) - 1))


def resolve_scope(scope: str, workspace: Path) -> Path:
    if scope.startswith("~"):
        return Path(scope).expanduser().resolve()
    path = Path(scope)
    if not path.is_absolute():
        path = workspace / path
    return path.resolve()


def slugify_title(title: str | None, *, fallback: str = "run") -> str:
    """Turn an OpenCode session title into a safe on-disk folder prefix."""
    raw = unicodedata.normalize("NFKC", (title or "")).strip().lower()
    ascii_only = "".join(char if char.isascii() and (char.isalnum() or char in "-_ ") else "-"
                         for char in raw)
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_only).strip("-")
    slug = re.sub(r"-+", "-", slug)[:40].strip("-")
    if not slug or not _SLUG_RE.fullmatch(slug):
        slug = fallback
    return slug
