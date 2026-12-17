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
_PIP_MODULES = frozenset({"pip", "pip.__main__"})
_INLINE_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_MAX_UNWRAP = 4
_DYNAMIC_RE = re.compile(r"[$`]|%[^%\s]+%")
_SUDO_VALUE_FLAGS = frozenset({
    "-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U", "-D", "-R",
    "--user", "--group", "--host", "--prompt", "--close-from", "--role",
    "--type", "--other-user", "--command-timeout", "--chdir",
})
_ENV_VALUE_FLAGS = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"})
_TIMEOUT_VALUE_FLAGS = frozenset({"-k", "--kill-after", "-s", "--signal"})


class _Unstatic:
    """An inner command that is not a static string (for example ``eval $cmd``)."""


_UNSTATIC = _Unstatic()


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


def _is_static_text(text: str) -> bool:
    return _DYNAMIC_RE.search(text) is None


def _consume_valued_options(tokens: list[str], index: int, value_flags: frozenset[str]) -> int:
    """Skip wrapper options starting at ``index`` and return the command index."""
    while index < len(tokens):
        tok = tokens[index]
        if tok == "--":
            return index + 1
        if not tok.startswith("-"):
            return index
        flag = tok.split("=", 1)[0]
        index += 2 if flag in value_flags and "=" not in tok else 1
    return index


def _skip_one_wrapper(name: str, tokens: list[str], index: int) -> int | None:
    """Return the index after one prefix wrapper, or None when ``name`` is the real command."""
    if name == "sudo":
        return _consume_valued_options(tokens, index + 1, _SUDO_VALUE_FLAGS)
    if name == "env":
        cursor = index + 1
        while cursor < len(tokens):
            tok = tokens[cursor]
            if tok == "--":
                return cursor + 1
            if _ENV_ASSIGN_RE.match(tok):
                cursor += 1
                continue
            if tok.startswith("-"):
                flag = tok.split("=", 1)[0]
                cursor += 2 if flag in _ENV_VALUE_FLAGS and "=" not in tok else 1
                continue
            return cursor
        return cursor
    if name == "command":
        cursor = index + 1
        while cursor < len(tokens) and tokens[cursor] in {"-p", "-v", "-V"}:
            cursor += 1
        if cursor < len(tokens) and tokens[cursor] == "--":
            return cursor + 1
        return cursor
    if name == "timeout":
        cursor = index + 1
        while cursor < len(tokens):
            tok = tokens[cursor]
            if tok == "--":
                cursor += 1
                break
            if tok.startswith("-"):
                flag = tok.split("=", 1)[0]
                cursor += 2 if flag in _TIMEOUT_VALUE_FLAGS and "=" not in tok else 1
                continue
            cursor += 1
            break
        return cursor
    if name == "nice":
        cursor = index + 1
        if cursor >= len(tokens):
            return cursor
        tok = tokens[cursor]
        if tok in {"-n", "--adjustment"}:
            return cursor + 2
        if tok.startswith("--adjustment="):
            return cursor + 1
        if re.fullmatch(r"-\d+", tok):
            return cursor + 1
        return cursor
    if name == "nohup":
        cursor = index + 1
        if cursor < len(tokens) and tokens[cursor] == "--":
            return cursor + 1
        return cursor
    if name == "time":
        cursor = index + 1
        if cursor < len(tokens) and tokens[cursor] in {"-p", "--portability"}:
            return cursor + 1
        return cursor
    if name == "exec":
        cursor = index + 1
        while cursor < len(tokens):
            tok = tokens[cursor]
            if tok == "--":
                return cursor + 1
            if tok in {"-a", "--argv0"}:
                cursor += 2
                continue
            if tok.startswith("-") and not tok.startswith("--"):
                cursor += 1
                continue
            return cursor
        return cursor
    return None


def _command_start(tokens: list[str]) -> int:
    """Index of the real command after env assignments and prefix wrappers."""
    index = 0
    while index < len(tokens):
        if _ENV_ASSIGN_RE.match(tokens[index]):
            index += 1
            continue
        nxt = _skip_one_wrapper(_executable_name(tokens[index]), tokens, index)
        if nxt is None or nxt <= index:
            return index
        index = nxt
    return index


def _joined_static(tokens: list[str]) -> str | _Unstatic | None:
    if not tokens:
        return None
    text = tokens[0] if len(tokens) == 1 else " ".join(tokens)
    if not _is_static_text(text):
        return _UNSTATIC
    return text


def _inline_shell_script(rest: list[str]) -> str | _Unstatic | None:
    pos = 0
    while pos < len(rest):
        tok = rest[pos]
        if tok == "--":
            return None
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            if pos + 1 >= len(rest):
                return None
            script = rest[pos + 1]
            if not _is_static_text(script):
                return _UNSTATIC
            return script
        if tok.startswith("-"):
            pos += 1
            continue
        return None
    return None


def _switch_script(rest: list[str], flags: frozenset[str]) -> str | _Unstatic | None:
    for index, tok in enumerate(rest):
        if tok.lower() in flags:
            return _joined_static(rest[index + 1:])
    return None


def _powershell_script(rest: list[str]) -> str | _Unstatic | None:
    encoded = {"-e", "-enc", "-encodedcommand", "/e", "/encodedcommand"}
    command_flags = {"-c", "-command", "/c", "/command"}
    for index, tok in enumerate(rest):
        flag = tok.lower().split("=", 1)[0]
        if flag in encoded:
            return _UNSTATIC
        if flag in command_flags:
            if "=" in tok:
                text = tok.split("=", 1)[1]
                if not text or not _is_static_text(text):
                    return _UNSTATIC
                return text
            return _joined_static(rest[index + 1:])
    return None


def _inner_script(exe: str, rest: list[str]) -> str | _Unstatic | None:
    """Inline command carried by a shell wrapper, if this executable is one."""
    if exe in _INLINE_SHELLS:
        return _inline_shell_script(rest)
    if exe == "eval":
        return _joined_static(rest)
    if exe == "cmd":
        return _switch_script(rest, frozenset({"/c", "/k", "-c", "-k"}))
    if exe in {"powershell", "pwsh"}:
        return _powershell_script(rest)
    return None


def _module_after_m(tok: str, rest: list[str], pos: int) -> tuple[str, int] | None:
    """Return ``(module, index after the module)`` for ``-m name`` or ``-mname``."""
    if tok == "-m":
        if pos + 1 >= len(rest):
            return None
        return rest[pos + 1], pos + 2
    if tok.startswith("-m") and not tok.startswith("--") and len(tok) > 2:
        return tok[2:], pos + 1
    return None


def _python_pip_tail(rest: list[str]) -> list[str] | None:
    """Tokens after the pip module when ``rest`` invokes ``python -m pip``."""
    pos = 0
    while pos < len(rest):
        tok = rest[pos]
        module = _module_after_m(tok, rest, pos)
        if module is not None:
            name, nxt = module
            if name.lower() not in _PIP_MODULES:
                return None
            return rest[nxt:]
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


def _package_after_pip_install(tail: list[str]) -> str | None:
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


def python_pip_package(tokens: list[str], depth: int = 0) -> str | None:
    """Package argument of ``python -m pip install <package>``, if that is the command."""
    if depth > _MAX_UNWRAP:
        return None
    idx = _command_start(tokens)
    if idx >= len(tokens):
        return None
    exe = _executable_name(tokens[idx])
    rest = tokens[idx + 1:]
    inner = _inner_script(exe, rest)
    if inner is _UNSTATIC:
        return None
    if isinstance(inner, str):
        segments = _split_segments(inner)
        if not segments:
            return None
        for segment in segments:
            package = python_pip_package(segment, depth + 1)
            if package:
                return package
        return None
    if not _is_python_interpreter(exe):
        return None
    tail = _python_pip_tail(rest)
    if tail is None:
        return None
    return _package_after_pip_install(tail)


def _infer_text(command: str, depth: int) -> list[str]:
    if depth > _MAX_UNWRAP:
        return []
    segments = _split_segments(command)
    if segments is None:
        return [kind for pattern, kind in _RULES if pattern.search(command)]
    kinds: list[str] = []
    for segment in segments:
        kinds.extend(_infer_segment(segment, depth))
    return kinds


def _infer_segment(tokens: list[str], depth: int = 0) -> list[str]:
    if depth > _MAX_UNWRAP:
        return []
    idx = _command_start(tokens)
    if idx >= len(tokens):
        return []
    args = tokens[idx:]
    exe = _executable_name(args[0])
    rest = args[1:]
    inner = _inner_script(exe, rest)
    if inner is _UNSTATIC:
        return []
    if isinstance(inner, str):
        return _infer_text(inner, depth + 1)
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
        return list(dict.fromkeys(_infer_text(command, 0)))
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
