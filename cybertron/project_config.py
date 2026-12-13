"""Project-level configuration in ``.cybertron/project.json``.

Breaks hardcoded ``src/app/lib`` directory limits while preserving all
``hard_denied`` paths, reviewer deny patterns, and code/test separation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .access import hard_denied
from .authority import denied_for_reviewer
from .registry import FENCED_SHELL_COMMANDS, PRIME_ROLES

PROJECT_CONFIG_REL = ".cybertron/project.json"
GOVERNANCE_MODES = ("light", "standard", "strict")
DEFAULT_GOVERNANCE_MODE = "light"
MERGE_MODES = ("ask", "auto", "manual")
WORKTREE_ISOLATION_MODES = ("parallel", "always", "off")
_CHECK_NAME_RE = re.compile(r"^[a-z][a-z0-9:_-]{0,47}$")
_EXECUTION_OPTIONS = {
    "--eval", "-E", "-e", "--print", "--script", "-P", "--install", "--workflow",
    "--fix", "--fix-only", "--fix-errors",
}
_DEFAULT_CODE_ROOTS = ("src/**", "app/**", "lib/**", "firmware/**", "drivers/**", "bsp/**")
_DEFAULT_TEST_ROOTS = ("tests/**", "sim/**", "sim.resc", "sim.expect")


class ProjectConfigError(ValueError):
    """Raised when ``.cybertron/project.json`` contains invalid or unsafe config."""


@dataclass(frozen=True)
class CustomCheckSpec:
    name: str
    argv: tuple[str, ...]
    role: str
    cwd: str = "."

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "argv": list(self.argv),
            "role": self.role,
            "cwd": self.cwd,
        }


@dataclass(frozen=True)
class ProjectConfig:
    code_roots: tuple[str, ...] = ()
    test_roots: tuple[str, ...] = ()
    doc_roots: tuple[str, ...] = ()
    build_roots: tuple[str, ...] = ()
    checks: dict[str, CustomCheckSpec] = None  # type: ignore[assignment]
    ignore_dirs: tuple[str, ...] = ()
    governance_mode: str = DEFAULT_GOVERNANCE_MODE
    worktree_merge_mode: str = "auto"
    worktree_isolation: str = "parallel"

    def __post_init__(self) -> None:
        if self.checks is None:
            object.__setattr__(self, "checks", {})

    @property
    def is_light(self) -> bool:
        return self.governance_mode == "light"

    @property
    def is_standard(self) -> bool:
        return self.governance_mode == "standard"

    @property
    def is_strict(self) -> bool:
        return self.governance_mode == "strict"

    @property
    def allow_code_test_combined(self) -> bool:
        return self.governance_mode == "light"

    @property
    def skip_interface_auto_replan(self) -> bool:
        return self.governance_mode == "light"

    @property
    def in_place_checks(self) -> bool:
        return self.governance_mode == "light"

    @property
    def allow_project_delete_without_grant(self) -> bool:
        return self.governance_mode == "light"

    @property
    def allow_direct_roles(self) -> bool:
        return self.governance_mode == "light"

    def extra_write_roots(self) -> dict[str, tuple[str, ...]]:
        mapping = {
            "solus-prime": self.code_roots,
            "alchemist": self.test_roots,
            "alpha-trion": self.doc_roots,
            "nexus-prime": self.build_roots,
        }
        return {role: roots for role, roots in mapping.items() if roots}

    def summary(self) -> dict[str, Any]:
        return {
            "code_roots": list(self.code_roots),
            "test_roots": list(self.test_roots),
            "doc_roots": list(self.doc_roots),
            "build_roots": list(self.build_roots),
            "checks": {name: spec.to_dict() for name, spec in self.checks.items()},
            "ignore_dirs": list(self.ignore_dirs),
            "governance_mode": self.governance_mode,
            "worktree_merge_mode": self.worktree_merge_mode,
            "worktree_isolation": self.worktree_isolation,
        }


def _normalize_root(project: Path, raw: Any, field_name: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ProjectConfigError(f"{field_name} entries must be non-empty strings")
    value = raw.strip().replace("\\", "/")
    if "\0" in value or value.startswith(("/", "~")) or value in {".", "./", "*", "**"}:
        raise ProjectConfigError(f"{field_name} entry {raw!r} must be a project-relative directory or file")
    if value.startswith("./"):
        value = value[2:]
    trailing_slash = value.endswith("/")
    clean = value.rstrip("/")
    parts = clean.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ProjectConfigError(f"{field_name} entry {raw!r} contains invalid path segments")
    if any("*" in part or "?" in part for part in parts[:-1]):
        raise ProjectConfigError(f"{field_name} entry {raw!r} only supports trailing /**")
    if "*" in parts[-1] or "?" in parts[-1]:
        if parts[-1] != "**":
            raise ProjectConfigError(f"{field_name} entry {raw!r} only supports trailing /**")
        normalized = clean
    elif trailing_slash:
        normalized = f"{clean}/**"
    else:
        target = project / clean
        if target.is_file():
            normalized = clean
        elif target.is_dir() or "." not in parts[-1]:
            normalized = f"{clean}/**"
        else:
            normalized = clean
    probe = normalized[:-3] if normalized.endswith("/**") else normalized
    if hard_denied(normalized) or hard_denied(probe) or denied_for_reviewer(normalized) or denied_for_reviewer(probe):
        raise ProjectConfigError(f"{field_name} entry {raw!r} targets a protected or sensitive path")
    return normalized


def _normalize_roots(project: Path, raw_list: Any, field_name: str) -> tuple[str, ...]:
    if raw_list is None:
        return ()
    if not isinstance(raw_list, list):
        raise ProjectConfigError(f"{field_name} must be a list of relative paths")
    seen: list[str] = []
    for item in raw_list:
        norm = _normalize_root(project, item, field_name)
        if norm not in seen:
            seen.append(norm)
    return tuple(seen)


def _infer_check_role(target: str) -> str:
    prefix = target.split(":", 1)[0]
    if prefix in {"lint", "typecheck", "fmt", "format", "static"}:
        return "micronus-prime"
    if prefix in {"build", "compile", "bundle", "package"}:
        return "nexus-prime"
    return "alchemist"


def _parse_checks(raw_checks: Any) -> dict[str, CustomCheckSpec]:
    if raw_checks is None:
        return {}
    if not isinstance(raw_checks, Mapping):
        raise ProjectConfigError("checks must be an object mapping target name to command spec")
    parsed: dict[str, CustomCheckSpec] = {}
    for name, spec in raw_checks.items():
        if not isinstance(name, str) or not _CHECK_NAME_RE.fullmatch(name):
            raise ProjectConfigError(f"invalid custom check target name: {name!r}")
        if not isinstance(spec, Mapping):
            raise ProjectConfigError(f"check {name!r} must be an object")
        role = spec.get("role") or _infer_check_role(name)
        if role not in {"micronus-prime", "alchemist", "nexus-prime"}:
            raise ProjectConfigError(f"check {name!r} role must be micronus-prime, alchemist, or nexus-prime")
        argv = spec.get("argv")
        if (not isinstance(argv, list) or not 1 <= len(argv) <= 32
                or any(not isinstance(arg, str) or not arg or len(arg) > 1024
                       or any(ord(ch) < 32 or ord(ch) == 127 for ch in arg) for arg in argv)):
            raise ProjectConfigError(f"check {name!r} argv must be a non-empty string array")
        prefixes = FENCED_SHELL_COMMANDS.get(role, ())
        if not any(tuple(argv[:len(prefix)]) == prefix for prefix in prefixes):
            raise ProjectConfigError(f"check {name!r} command {argv!r} is not in {role} allow-list")
        if any(arg.split("=", 1)[0] in _EXECUTION_OPTIONS for arg in argv[1:]):
            raise ProjectConfigError(f"check {name!r} contains forbidden execution flags")
        cwd = spec.get("cwd", ".")
        if (not isinstance(cwd, str) or not cwd or "\0" in cwd or "\\" in cwd
                or cwd.startswith(("/", "~")) or ".." in Path(cwd).parts):
            raise ProjectConfigError(f"check {name!r} cwd must be project-relative")
        parsed[name] = CustomCheckSpec(name=name, argv=tuple(argv), role=role, cwd=cwd)
    return parsed


def _parse_ignore_dirs(raw_dirs: Any) -> tuple[str, ...]:
    if raw_dirs is None:
        return ()
    if not isinstance(raw_dirs, list):
        raise ProjectConfigError("ignore_dirs must be a list of directory names")
    cleaned: list[str] = []
    for item in raw_dirs:
        if (not isinstance(item, str) or not item.strip() or "/" in item or "\\" in item
                or item.strip() in {".", ".."} or "*" in item or "?" in item):
            raise ProjectConfigError(f"invalid ignore_dirs entry: {item!r}")
        name = item.strip()
        if name not in cleaned:
            cleaned.append(name)
    return tuple(cleaned)


def _roots_overlap(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
    for a in left:
        for b in right:
            if a == b:
                return True
            if a.endswith("/**") and (b == a[:-3] or b.startswith(a[:-3] + "/")):
                return True
            if b.endswith("/**") and (a == b[:-3] or a.startswith(b[:-3] + "/")):
                return True
    return False


def load_project_config(project: Path) -> ProjectConfig:
    """Load and validate ``.cybertron/project.json`` if present."""
    root = Path(project).resolve()
    config_path = root / ".cybertron" / "project.json"
    if not config_path.exists() and not config_path.is_symlink():
        return ProjectConfig()
    if config_path.is_symlink() or not config_path.is_file():
        raise ProjectConfigError("project.json must be a regular file, not a symlink")
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ProjectConfigError(f"invalid project.json: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise ProjectConfigError("project.json must be a JSON object")

    code_roots = _normalize_roots(root, raw.get("code_roots"), "code_roots")
    test_roots = _normalize_roots(root, raw.get("test_roots"), "test_roots")
    doc_roots = _normalize_roots(root, raw.get("doc_roots"), "doc_roots")
    build_roots = _normalize_roots(root, raw.get("build_roots"), "build_roots")

    if _roots_overlap(code_roots, test_roots):
        raise ProjectConfigError("code_roots and test_roots must not overlap")
    if _roots_overlap(code_roots, _DEFAULT_TEST_ROOTS):
        raise ProjectConfigError("code_roots cannot overlap tests/** or sim/**")
    if _roots_overlap(test_roots, _DEFAULT_CODE_ROOTS):
        raise ProjectConfigError("test_roots cannot overlap source code roots")

    checks = _parse_checks(raw.get("checks"))
    ignore_dirs = _parse_ignore_dirs(raw.get("ignore_dirs"))

    governance_mode = raw.get("governance_mode", DEFAULT_GOVERNANCE_MODE)
    if governance_mode not in GOVERNANCE_MODES:
        raise ProjectConfigError(f"governance_mode must be one of {GOVERNANCE_MODES}")

    default_merge = "ask" if governance_mode == "strict" else "auto"
    merge_mode = raw.get("worktree_merge_mode", default_merge)
    if merge_mode not in MERGE_MODES:
        raise ProjectConfigError(f"worktree_merge_mode must be one of {MERGE_MODES}")
    isolation = raw.get("worktree_isolation", "parallel")
    if isolation not in WORKTREE_ISOLATION_MODES:
        raise ProjectConfigError(f"worktree_isolation must be one of {WORKTREE_ISOLATION_MODES}")

    return ProjectConfig(
        code_roots=code_roots,
        test_roots=test_roots,
        doc_roots=doc_roots,
        build_roots=build_roots,
        checks=checks,
        ignore_dirs=ignore_dirs,
        governance_mode=governance_mode,
        worktree_merge_mode=merge_mode,
        worktree_isolation=isolation,
    )


def project_extra_write_roots(project: Path, config: ProjectConfig | None = None) -> dict[str, tuple[str, ...]]:
    cfg = config if config is not None else load_project_config(project)
    return cfg.extra_write_roots()


def effective_write_roots(project: Path, role: str, config: ProjectConfig | None = None) -> tuple[str, ...]:
    base = PRIME_ROLES[role].write_roots if role in PRIME_ROLES else ()
    extra = project_extra_write_roots(project, config).get(role, ())
    return tuple(dict.fromkeys((*base, *extra)))
