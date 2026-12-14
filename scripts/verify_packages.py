"""Verify both release packages carry the same 13 agents and command."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from zipfile import ZipFile


def _assert_clean_files(paths: set[str], label: str) -> None:
    forbidden = sorted(
        item for item in paths
        if "/__pycache__/" in f"/{item}"
        or item.endswith((".pyc", ".pyo", ".DS_Store"))
    )
    assert not forbidden, f"{label} contains forbidden build artifacts: {forbidden}"


def main() -> None:
    npm_manifest = json.loads(Path(sys.argv[1]).read_text())[0]
    npm_files = {item["path"] for item in npm_manifest["files"]}
    _assert_clean_files(npm_files, "npm package")
    root_version = json.loads(Path("package.json").read_text(encoding="utf-8"))["version"]
    dsh_pkg = Path("payload/dsh-adapter/package.json")
    assert dsh_pkg.is_file(), "payload/dsh-adapter/package.json missing"
    assert json.loads(dsh_pkg.read_text(encoding="utf-8"))["version"] == root_version, (
        "payload/dsh-adapter/package.json version mismatch"
    )
    wheel = next(Path(sys.argv[2]).glob("cybertron_agents-*.whl"))
    with ZipFile(wheel) as archive:
        wheel_files = set(archive.namelist())
        _assert_clean_files(wheel_files, "python wheel")
        wheel_dsh_pkg = json.loads(archive.read("cybertron/payload/dsh-adapter/package.json").decode("utf-8"))
        assert wheel_dsh_pkg["version"] == root_version, (
            "cybertron/payload/dsh-adapter/package.json version mismatch"
        )
        npm_agents = {name.removeprefix("payload/agents/") for name in npm_files
                      if name.startswith("payload/agents/") and name.endswith(".md")}
        wheel_agents = {name.removeprefix("cybertron/payload/agents/") for name in wheel_files
                        if name.startswith("cybertron/payload/agents/") and name.endswith(".md")}
        assert len(npm_agents) == 13 and npm_agents == wheel_agents
        command = "cybertron.md"
        assert f"payload/commands/{command}" in npm_files
        assert f"cybertron/payload/commands/{command}" in wheel_files
        assert archive.read(f"cybertron/payload/commands/{command}") == (
            Path(".opencode/commands") / command).read_bytes()
        for agent in npm_agents:
            assert archive.read(f"cybertron/payload/agents/{agent}") == (
                Path(".opencode/agents") / agent).read_bytes()
        for name in ("cybertron.js", "hook_logic.mjs", "shell_policy.mjs"):
            plugin = f"plugins/{name}"
            assert f"payload/{plugin}" in npm_files, plugin
            assert f"cybertron/payload/{plugin}" in wheel_files, plugin
            assert archive.read(f"cybertron/payload/{plugin}") == (
                Path("cybertron/v6_plugin") / name).read_bytes(), plugin
        dsh_files = ("package.json", "cordis.patch.yml", "index.js", "bridge.js", "roles_manifest.mjs",
                     "icon.svg", "locale/en.json", "locale/zh.json", "docs/DETAIL.md")
        for rel in dsh_files:
            npm_path = f"payload/dsh-adapter/{rel}"
            wheel_path = f"cybertron/payload/dsh-adapter/{rel}"
            assert npm_path in npm_files, npm_path
            assert wheel_path in wheel_files, wheel_path
            assert archive.read(wheel_path) == (Path("cybertron/dsh_adapter") / rel).read_bytes()

        runtime = {path.name for path in Path("cybertron").glob("*.py")}
        for filename in runtime:
            npm_path = f"payload/cybertron-runtime/cybertron/{filename}"
            wheel_path = f"cybertron/payload/cybertron-runtime/cybertron/{filename}"
            assert npm_path in npm_files and wheel_path in wheel_files
            assert archive.read(wheel_path) == (Path("cybertron") / filename).read_bytes()
    print("npm and Python packages contain the same agents, command, plugin and runtime")


if __name__ == "__main__":
    main()
