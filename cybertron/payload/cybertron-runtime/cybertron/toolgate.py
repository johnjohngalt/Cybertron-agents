"""Infer the Grant kinds a concrete tool call needs.

Node ``requires`` is the explicit contract.  This module is the safety net for
concrete commands: a ``git push`` or ``openocd`` call cannot bypass a Grant just
because the planner forgot to declare it.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any, Mapping


_RULES = (
    (re.compile(r"\bgit\s+push\b", re.I), "vcs.push"),
    (re.compile(r"\bgit\s+(?:add|commit|tag|reset|rebase|clean|merge|cherry-pick|revert)\b", re.I), "vcs.write"),
    (re.compile(r"\b(?:openocd|esptool|st-flash)\b|\bpio\s+run\b[^\n]*(?:-t\s*upload|--target(?:=|\s+)upload|--upload-port)\b|\bmake\s+flash\b", re.I), "device"),
    (re.compile(r"\b(?:docker\s+push|kubectl\s+(?:apply|delete)|ssh|scp|rsync)\b", re.I), "deploy"),
    (re.compile(r"\b(?:pip3?|pipx|uv|npm|pnpm|yarn|cargo|go)\s+(?:install|i|add|sync|ci|fetch|get|mod\s+tidy)\b", re.I), "pkg.install"),
    (re.compile(r"\b(?:curl|wget)\b", re.I), "network.read"),
)
_GIT_VALUE_FLAGS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
_GIT_WRITE_SUBCOMMANDS = frozenset({"add", "commit", "tag", "reset", "rebase", "clean", "merge", "cherry-pick", "revert"})
_PKG_WRITE_SUBCOMMANDS = {
    "pip": frozenset({"install"}),
    "pip3": frozenset({"install"}),
    "pipx": frozenset({"install", "upgrade", "reinstall"}),
    "uv": frozenset({"add", "sync", "pip"}),
    "npm": frozenset({"install", "i", "ci", "add", "update"}),
    "pnpm": frozenset({"install", "i", "add", "update"}),
    "yarn": frozenset({"add", "install", "up", "upgrade"}),
    "cargo": frozenset({"install", "add", "fetch", "update"}),
    "go": frozenset({"install", "get"}),
}
_SHELL_SEPARATORS = {";", "&&", "||", "|", "\n", "&"}
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
_COMMAND_SUFFIXES = (".exe", ".cmd", ".bat")
_PYTHON_EXE_RE = re.compile(r"^(?:py|python\d*(?:\.\d+)?)$")
_PYTHON_VALUE_FLAGS = frozenset({"-X", "-W", "-c"})


def _is_python_interpreter(exe: str) -> bool:
    """True for python, python3, py, and versioned names such as python3.13."""
    return _PYTHON_EXE_RE.fullmatch(exe) is not None


def _executable_name(token: str) -> str:
    """Basename of a command, without a Windows executable suffix."""
    name = Path(token).name.lower()
    for suffix in _COMMAND_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            return name[:-len(suffix)]
    return name


def _split_segments(command: str) -> list[list[str]] | None:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return None
    segments: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token in _SHELL_SEPARATORS or (token and set(token) <= set(";&|\n")):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def _skip_wrappers(tokens: list[str]) -> int:
    idx = 0
    while idx < len(tokens) and (_ENV_ASSIGN_RE.match(tokens[idx]) or tokens[idx] in {"env", "command", "sudo"}):
        idx += 1
    return idx


def _python_pip_tail(rest: list[str]) -> list[str] | None:
    """Tokens after ``pip`` when ``rest`` is ``[-X utf8] -m pip ...``."""
    pos = 0
    while pos < len(rest):
        tok = rest[pos]
        if tok == "-m":
            if pos + 1 >= len(rest) or rest[pos + 1].lower() != "pip":
                return None
            return rest[pos + 2:]
        if not tok.startswith("-"):
            return None
        flag = tok.split("=", 1)[0]
        pos += 2 if flag in _PYTHON_VALUE_FLAGS and "=" not in tok else 1
    return None


def _python_pip_install(rest: list[str]) -> bool:
    tail = _python_pip_tail(rest)
    if tail is None:
        return False
    subs = [tok.lower() for tok in tail if not tok.startswith("-")]
    return bool(subs) and subs[0] == "install"


def python_pip_package(tokens: list[str]) -> str | None:
    """Package argument of ``python -m pip install <package>``, if that is the command."""
    idx = _skip_wrappers(tokens)
    if idx >= len(tokens) or not _is_python_interpreter(_executable_name(tokens[idx])):
        return None
    tail = _python_pip_tail(tokens[idx + 1:])
    if tail is None:
        return None
    pos = 0
    while pos < len(tail) and tail[pos].startswith("-"):
        pos += 1
    if pos >= len(tail) or tail[pos].lower() != "install":
        return None
    pos += 1
    while pos < len(tail) and tail[pos].startswith("-"):
        pos += 1
    if pos < len(tail):
        return tail[pos]
    return None


def _infer_segment(tokens: list[str]) -> list[str]:
    idx = _skip_wrappers(tokens)
    if idx >= len(tokens):
        return []
    args = tokens[idx:]
    exe = _executable_name(args[0])
    rest = args[1:]
    kinds: list[str] = []
    if exe == "git":
        pos = 0
        while pos < len(rest) and rest[pos].startswith("-"):
            flag = rest[pos]
            if flag in _GIT_VALUE_FLAGS and "=" not in flag:
                pos += 2
            else:
                pos += 1
        if pos < len(rest):
            sub = rest[pos].lower()
            if sub == "push":
                kinds.append("vcs.push")
            elif sub in _GIT_WRITE_SUBCOMMANDS:
                kinds.append("vcs.write")
            elif sub in {"checkout", "switch"} and any(a in {"-f", "--force", "-b", "-B", "-c", "--orphan"} for a in rest[pos + 1:]):
                kinds.append("vcs.write")
    elif exe in {"openocd", "esptool", "esptool.py", "st-flash"}:
        kinds.append("device")
    elif exe in {"pio", "platformio"} and rest and rest[0].lower() == "run":
        for j, tok in enumerate(rest[1:]):
            if tok == "--upload-port" or tok.startswith("--upload-port=") or tok == "--target=upload" or tok == "-tupload":
                kinds.append("device")
                break
            if tok in {"-t", "--target"} and j + 2 < len(rest) and rest[j + 2].lower() == "upload":
                kinds.append("device")
                break
    elif exe == "make" and any(tok.lower() == "flash" for tok in rest if not tok.startswith("-")):
        kinds.append("device")
    elif exe == "cmake" and "--build" in rest:
        for j, tok in enumerate(rest):
            if tok == "--target=flash" or (tok in {"-t", "--target"} and j + 1 < len(rest) and rest[j + 1].lower() == "flash"):
                kinds.append("device")
                break
    elif exe == "docker" and rest and rest[0].lower() == "push":
        kinds.append("deploy")
    elif exe == "kubectl":
        subs = [tok.lower() for tok in rest if not tok.startswith("-")]
        if subs and subs[0] in {"apply", "delete"}:
            kinds.append("deploy")
    elif exe in {"ssh", "scp", "rsync"}:
        kinds.append("deploy")
    elif exe in {"curl", "wget"}:
        kinds.append("network.read")
    elif _is_python_interpreter(exe) and _python_pip_install(rest):
        kinds.append("pkg.install")
    elif exe in _PKG_WRITE_SUBCOMMANDS:
        subs = [tok.lower() for tok in rest if not tok.startswith("-")]
        if exe == "yarn" and not subs:
            kinds.append("pkg.install")
        elif exe == "go" and len(subs) >= 2 and subs[0] == "mod" and subs[1] == "tidy":
            kinds.append("pkg.install")
        elif exe == "uv" and len(subs) >= 2 and subs[0] == "pip" and subs[1] == "install":
            kinds.append("pkg.install")
        elif subs and subs[0] in _PKG_WRITE_SUBCOMMANDS[exe]:
            kinds.append("pkg.install")
    return kinds


def _command(tool: str, payload: Mapping[str, Any] | str | None) -> str | None:
    if tool in {"bash", "shell"} and isinstance(payload, str):
        return payload
    if not isinstance(payload, Mapping):
        return None
    if tool in {"bash", "shell"}:
        value = payload.get("command") or payload.get("cmd")
        return value if isinstance(value, str) else None
    return None


def _path(tool: str, payload: Mapping[str, Any] | str | None) -> str | None:
    if not isinstance(payload, Mapping):
        return None
    if tool in {"write", "edit", "apply_patch"}:
        for key in ("filePath", "file_path", "path", "file"):
            value = payload.get(key)
            if isinstance(value, str):
                return value
    return None


def infer(tool: str, payload: Mapping[str, Any] | str | None,
          project: Path) -> list[str]:
    command = _command(tool, payload)
    if command is not None:
        segments = _split_segments(command)
        if segments is None:
            kinds = [kind for pattern, kind in _RULES if pattern.search(command)]
        else:
            kinds = []
            for segment in segments:
                kinds.extend(_infer_segment(segment))
        return list(dict.fromkeys(kinds))
    path = _path(tool, payload)
    if path is not None:
        target = Path(path)
        if target.is_absolute():
            resolved = target.resolve()
        else:
            resolved = (Path(project) / target).resolve()
        try:
            resolved.relative_to(Path(project).resolve())
        except ValueError:
            return ["write.expand"]
    return []
