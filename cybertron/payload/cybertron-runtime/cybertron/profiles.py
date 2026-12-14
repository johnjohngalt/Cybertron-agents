"""Fixed, sandboxed check profiles for v6 projects.

Commands are selected by the kernel, never supplied by a model.  Checks run
against a disposable project copy so build products cannot change the source.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .project_config import ProjectConfigError, load_project_config
from .scope_guard import PRUNED_DIRS, ScopeGuard


class CheckRejected(ValueError):
    pass


CHECK_TARGETS = {
    "lint": ("review.l1", "micronus-prime"),
    "build": ("toolchain", "nexus-prime"),
    "test": ("test.write", "alchemist"),
    "sim": ("test.write", "alchemist"),
}

PROFILE_TOOLS = {
    "python": {"test": ("python3",)},
    "node": {"test": ("node",)},
    "go": {"test": ("go",), "lint": ("go",), "build": ("go",)},
    "rust": {"test": ("cargo",), "lint": ("cargo",), "build": ("cargo",)},
    "renode": {"sim": ("renode",)},
    "cmake-c": {"lint": ("cmake", "clang-tidy"), "build": ("cmake",)},
    "cmake-arm": {"lint": ("cmake", "clang-tidy", "arm-none-eabi-gcc"),
                  "build": ("cmake", "arm-none-eabi-gcc")},
}

_ROLE_CAPABILITY = {
    "micronus-prime": "review.l1",
    "nexus-prime": "toolchain",
    "alchemist": "test.write",
}

_DEFAULT_CHECK_IGNORE = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".cache",
    ".next", ".nuxt", ".turbo", ".svelte-kit", ".parcel-cache",
    "coverage", ".tox", ".eggs", "dist", "target", ".gradle", ".idea",
})


@dataclass(frozen=True)
class CheckReceipt:
    source: str
    command: str
    exit: int
    utc: str
    sha256: str
    output: str

    def to_dict(self) -> dict:
        return vars(self).copy()


def has_discoverable_python_tests(project: Path) -> bool:
    """True when ``run_check`` would see a ``test*.py`` module.

    Discovery matches ``run_check``: ``tests/`` when that directory exists,
    otherwise the project root. Directories the sandbox copy omits are skipped,
    so a suite that lives only under ``node_modules`` or ``.venv`` does not count.
    """
    project = Path(project)
    tests_dir = project / "tests"
    start = tests_dir if tests_dir.is_dir() else project
    ignored = set(_DEFAULT_CHECK_IGNORE)
    ignored.add("build")
    try:
        ignored.update(load_project_config(project).ignore_dirs)
    except ProjectConfigError:
        pass
    for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
        current = Path(dirpath)
        blocked = ignored | {".cybertron"} if current == project else ignored
        dirnames[:] = [
            name for name in dirnames
            if name not in blocked and not (current / name).is_symlink()
        ]
        for name in filenames:
            if not (name.startswith("test") and name.endswith(".py")):
                continue
            path = current / name
            if not path.is_symlink() and path.is_file():
                return True
    return False


def _has_bare_python_layout(project: Path) -> bool:
    """Detect bare Python projects (requirements.txt or project-owned .py files)."""
    requirements = project / "requirements.txt"
    if requirements.is_file() and not requirements.is_symlink():
        return True
    ignored = set(_DEFAULT_CHECK_IGNORE) | {".cybertron"}
    try:
        ignored.update(load_project_config(project).ignore_dirs)
    except ProjectConfigError:
        pass
    for dirpath, dirnames, filenames in os.walk(project, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in ignored and not (current / name).is_symlink()
        )
        for name in filenames:
            if name.endswith(".py") and not (current / name).is_symlink():
                return True
    return False


def detect_profile(project: Path) -> str:
    if (project / "CMakeLists.txt").is_file():
        if any(project.rglob("*.ioc")) or any(project.rglob("*toolchain*.cmake")):
            return "cmake-arm"
        return "cmake-c"
    if (project / "pyproject.toml").is_file() or (project / "setup.py").is_file():
        return "python"
    if (project / "package.json").is_file():
        return "node"
    if (project / "go.mod").is_file():
        return "go"
    if (project / "Cargo.toml").is_file():
        return "rust"
    if (project / "sim.resc").is_file() and (project / "sim.expect").is_file():
        return "renode"
    if _has_bare_python_layout(project):
        return "python"
    raise CheckRejected("no supported toolchain profile detected")


def available_check_targets(project: Path) -> dict[str, tuple[str, str]]:
    targets = dict(CHECK_TARGETS)
    try:
        cfg = load_project_config(project)
    except ProjectConfigError:
        return targets
    for name, spec in cfg.checks.items():
        targets[name] = (_ROLE_CAPABILITY[spec.role], spec.role)
    return targets


def _sandbox_profile(scratch: Path) -> str:
    # CMake and Apple toolchain need OS services and the four inert /dev files.
    # Renode keeps its own config/history under the macOS Application Support
    # directory; that narrow tool-state write is allowed so the simulator can
    # start while project and arbitrary home writes remain denied.
    renode_support = Path.home() / "Library" / "Application Support" / "renode"
    # All other device reads, network access, and writes outside scratch are
    # denied.  /dev/null is also needed as a write sink by toolchain scripts.
    return (
        "(version 1)\n(allow default)\n(deny network*)\n"
        "(deny file-write*)\n"
        f'(allow file-write* (subpath "{scratch}"))\n'
        f'(allow file-write* (subpath "{renode_support}"))\n'
        '(allow file-write* (literal "/dev/null"))\n'
        '(deny file-read* (subpath "/dev"))\n'
        '(allow file-read* (literal "/dev/null"))\n'
        '(allow file-read* (literal "/dev/zero"))\n'
        '(allow file-read* (literal "/dev/random"))\n'
        '(allow file-read* (literal "/dev/urandom"))\n'
    )


def _check_ignore(project: Path, target: str):
    ignored = set(_DEFAULT_CHECK_IGNORE)
    if target != "sim":
        ignored.add("build")
    try:
        ignored.update(load_project_config(project).ignore_dirs)
    except ProjectConfigError:
        pass

    def ignore(directory: str, names: list[str]) -> set[str]:
        blocked = ignored | {".cybertron"} if Path(directory) == project else ignored
        return blocked.intersection(names)

    return ignore


def check_inputs_digest(project: Path, target: str) -> str:
    ignore = _check_ignore(project, target)
    snapshot = ScopeGuard(project, ()).snapshot(ignore=ignore)
    visible = {name: (state.kind, state.mode, state.sha256)
               for name, state in snapshot.entries.items()}
    return hashlib.sha256(json.dumps(visible, sort_keys=True).encode()).hexdigest()


def _copy_project(project: Path, destination: Path, target: str) -> None:
    shutil.copytree(project, destination, symlinks=True, ignore=_check_ignore(project, target))
    for path in destination.rglob("*"):
        if path.is_symlink():
            raise CheckRejected(f"project contains a symlink: {path.relative_to(destination)}")


def _binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if name == "clang-tidy":
        for prefix in ("/opt/homebrew", "/usr/local"):
            homebrew = Path(prefix) / "opt" / "llvm" / "bin" / "clang-tidy"
            if homebrew.is_file():
                return str(homebrew)
    raise CheckRejected(f"required tool is unavailable: {name}")


def _clang_tidy_sdk_args() -> list[str]:
    if sys.platform != "darwin":
        return []
    result = subprocess.run([_binary("xcrun"), "--sdk", "macosx", "--show-sdk-path"],
                            capture_output=True, text=True, check=False)
    sdk = Path(result.stdout.strip())
    if result.returncode != 0 or not sdk.is_dir():
        raise CheckRejected("macOS SDK is unavailable for clang-tidy")
    return ["--extra-arg=-isysroot", f"--extra-arg={sdk}"]


def _run(argv: list[str], cwd: Path, scratch: Path) -> CheckReceipt:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch),
           "TMPDIR": str(scratch), "TMP": str(scratch), "TEMP": str(scratch),
           "XDG_CACHE_HOME": str(scratch),
           "GOCACHE": str(scratch / "go-cache"),
           "GOPATH": str(scratch / "gopath"),
           "CARGO_HOME": str(scratch / "cargo-home"),
           "npm_config_cache": str(scratch / "npm-cache"),
           "PYTHONHASHSEED": "0", "LANG": "C"}
    command = " ".join(argv)
    try:
        result = subprocess.run([_binary("sandbox-exec"), "-p", _sandbox_profile(scratch), *argv],
                                cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=120, check=False)
        code, output = result.returncode, result.stdout
    except subprocess.TimeoutExpired as exc:
        code, output = 124, str(exc.stdout or "") + "\ncheck timed out"
    return CheckReceipt("sandbox", command, code, datetime.now(timezone.utc).isoformat(),
                        hashlib.sha256(output.encode()).hexdigest(), output)


def check_profile(project: Path, target: str) -> str:
    """Check fixed runner prerequisites without running project code."""
    project = Path(project).resolve()
    if not project.is_dir():
        raise CheckRejected("invalid project or check target")
    try:
        cfg = load_project_config(project)
    except ProjectConfigError as exc:
        raise CheckRejected(str(exc)) from exc
    if target in cfg.checks:
        spec = cfg.checks[target]
        if not (project / spec.cwd).is_dir():
            raise CheckRejected(f"check {target!r} cwd is absent: {spec.cwd}")
        for tool in ("sandbox-exec", spec.argv[0]):
            _binary(tool)
        return f"custom:{spec.role}"
    if target not in CHECK_TARGETS:
        raise CheckRejected("invalid project or check target")
    if target == "sim":
        if not (project / "sim.resc").is_file() or not (project / "sim.expect").is_file():
            raise CheckRejected("sim target requires sim.resc and sim.expect")
        profile = "renode"
    else:
        profile = detect_profile(project)
    tools = PROFILE_TOOLS[profile].get(target)
    if tools is None:
        if profile.startswith("cmake-") and target == "test":
            raise CheckRejected("CMake test target requires a declared test framework")
        raise CheckRejected(f"{profile} profile does not provide {target}")
    # sim.expect is a project script compared with locale-decoded Renode output.
    if target == "sim" and not (project / "sim.expect").read_text().strip():
        raise CheckRejected("sim.expect is empty")
    for tool in ("sandbox-exec", *tools):
        _binary(tool)
    return profile


def verification_tools(project: Path) -> dict:
    targets = {}
    for target, (capability, role) in available_check_targets(project).items():
        try:
            status = {"available": True, "profile": check_profile(project, target)}
        except (CheckRejected, OSError) as exc:
            status = {"available": False, "reason": str(exc)}
        targets[target] = {**status, "kind": "verify", "capability": capability,
                           "role": role, "receipt": "sandbox"}
    return targets


def run_check(project: Path, target: str) -> dict:
    project = Path(project).resolve()
    profile = check_profile(project, target)
    with tempfile.TemporaryDirectory(prefix="cybertron-check-") as temporary:
        scratch = Path(temporary).resolve()
        copy = scratch / "project"
        _copy_project(project, copy, target)
        inputs_sha256 = check_inputs_digest(copy, target)
        receipts: list[CheckReceipt] = []
        if profile.startswith("custom:"):
            spec = load_project_config(project).checks[target]
            receipts.append(_run([_binary(spec.argv[0]), *spec.argv[1:]], copy / spec.cwd, scratch))
            passed = bool(receipts) and all(item.exit == 0 for item in receipts)
            return {"profile": profile, "target": target,
                    "status": "pass" if passed else "fail", "inputs_sha256": inputs_sha256,
                    "receipts": [item.to_dict() for item in receipts]}
        if profile == "renode":
            if target != "sim":
                raise CheckRejected(f"{profile} profile does not provide {target}")
            # Same locale encoding as check_profile; the string is matched
            # against subprocess output decoded with that encoding.
            expect = (copy / "sim.expect").read_text().strip()
            if not expect:
                raise CheckRejected("sim.expect is empty")
            receipts.append(_run([_binary("renode"), "--config",
                                  str(scratch / "renode-config.json"),
                                  "--console", "--disable-gui", "--plain", "sim.resc"],
                                 copy, scratch))
            output = receipts[-1].output
            passed = (receipts[-1].exit == 0 and expect in output
                      and "There was an error executing command" not in output)
            return {"profile": profile, "target": target,
                    "status": "pass" if passed else "fail", "inputs_sha256": inputs_sha256,
                    "receipts": [item.to_dict() for item in receipts]}
        if profile in {"cmake-c", "cmake-arm"}:
            if profile == "cmake-arm":
                _binary("arm-none-eabi-gcc")
            cmake = _binary("cmake")
            receipts.append(_run([cmake, "-S", ".", "-B", "build",
                                  "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"], copy, scratch))
            if receipts[-1].exit == 0:
                database = json.loads(
                    (copy / "build" / "compile_commands.json").read_text(encoding="utf-8"))
                if profile == "cmake-arm" and not any(
                    "arm-none-eabi" in entry.get("command", "") for entry in database
                ):
                    raise CheckRejected("ARM CMake profile did not select an ARM cross compiler")
                if target == "lint":
                    sources = sorted({str(Path(entry["file"]).resolve().relative_to(copy))
                                      for entry in database if Path(entry["file"]).suffix == ".c"})
                    if not sources:
                        raise CheckRejected("CMake compile database contains no C sources")
                    receipts.append(_run([_binary("clang-tidy"), "-p", "build",
                                          "--checks=clang-analyzer-*,bugprone-*",
                                          "--warnings-as-errors=*", *_clang_tidy_sdk_args(),
                                          *sources], copy, scratch))
                else:
                    receipts.append(_run([cmake, "--build", "build"], copy, scratch))
        elif profile == "python":
            if target != "test":
                raise CheckRejected(f"{profile} profile does not provide {target}")
            start_dir = "tests" if (copy / "tests").is_dir() else "."
            receipts.append(_run([_binary("python3"), "-m", "unittest", "discover", "-s", start_dir], copy, scratch))
        elif profile == "go":
            go = _binary("go")
            cmd = {"test": [go, "test", "./..."], "lint": [go, "vet", "./..."], "build": [go, "build", "./..."]}[target]
            receipts.append(_run(cmd, copy, scratch))
        elif profile == "rust":
            cargo = _binary("cargo")
            cmd = {"test": [cargo, "test"], "lint": [cargo, "clippy"], "build": [cargo, "check"]}[target]
            receipts.append(_run(cmd, copy, scratch))
        else:
            if target != "test":
                raise CheckRejected(f"{profile} profile does not provide {target}")
            receipts.append(_run([_binary("node"), "--test"], copy, scratch))
        passed = bool(receipts) and all(item.exit == 0 for item in receipts)
        if target == "test" and profile == "python":
            count = re.search(r"Ran (\d+) tests?", receipts[-1].output)
            passed = passed and count is not None and int(count.group(1)) > 0
        if target == "test" and profile == "node":
            count = re.search(r"(?:^|\n)(?:# )?tests? (\d+)", receipts[-1].output)
            passed = passed and count is not None and int(count.group(1)) > 0
        return {"profile": profile, "target": target,
                "status": "pass" if passed else "fail", "inputs_sha256": inputs_sha256,
                "receipts": [item.to_dict() for item in receipts]}
