"""Runtime JSON and the host bridge stay UTF-8 when the process locale is not.

These tests run on Linux. They force the C locale (ASCII text IO) and
PYTHONIOENCODING=gbk, which is a stand-in for the Windows ANSI code page.
They do not run on Windows.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHINESE = "修复登录页面的错误"
# Child source stays ASCII. The child parser turns this into CHINESE.
CHINESE_ESCAPE = r"\u4fee\u590d\u767b\u5f55\u9875\u9762\u7684\u9519\u8bef"

_V6_READ = """\
import sys
from pathlib import Path
from cybertron.v6_cli import _runs

text = "CHINESE_ESCAPE"
warnings = []
runs = _runs(Path(sys.argv[1]), warnings=warnings)
if warnings:
    sys.stderr.buffer.write(("\\n".join(warnings) + "\\n").encode("ascii", "backslashreplace"))
nodes = (runs[0]["state"].get("nodes") if runs else None) or []
title = runs[0]["meta"].get("title") if runs else None
objective = nodes[0].get("objective") if nodes else None
if len(runs) != 1 or title != text or objective != text:
    sys.stderr.buffer.write(b"run metadata mismatch\\n")
    raise SystemExit(1)
sys.stdout.buffer.write(b"ok\\n")
""".replace("CHINESE_ESCAPE", CHINESE_ESCAPE)

_RUNSTORE = """\
import json
import sys
from pathlib import Path
from cybertron.runstore import RunStore
from cybertron.side_effects import SideEffectGuard

text = "CHINESE_ESCAPE"
workspace = Path(sys.argv[1])
(workspace / "opencode.jsonc").write_text('{"default_agent":"prima"}\\n', encoding="utf-8")
store = RunStore(workspace)
created = store.create(text, mode="software")
events = store.events(created["run_id"])
guard_events = SideEffectGuard(store)._events(created["run_id"])
if json.dumps(events, ensure_ascii=False) != json.dumps(guard_events, ensure_ascii=False):
    raise SystemExit("side effect read diverged")
if text not in json.dumps(events, ensure_ascii=False):
    raise SystemExit("request missing from events")
raw = (store._locate(created["run_id"])[0] / "events.jsonl").read_bytes()
if text.encode("utf-8") not in raw:
    raise SystemExit("events.jsonl is not utf-8")
sys.stdout.buffer.write(b"ok\\n")
""".replace("CHINESE_ESCAPE", CHINESE_ESCAPE)


def _python(*args: str) -> list[str]:
    return [sys.executable, "-X", "utf8=0", *args]


def _with_repo_path(env: dict[str, str]) -> dict[str, str]:
    root = str(ROOT)
    current = env.get("PYTHONPATH")
    env["PYTHONPATH"] = root if not current else root + os.pathsep + current
    return env


def _ascii_locale_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LC_CTYPE"] = "C"
    env["LANG"] = "C"
    env["LANGUAGE"] = "C"
    env["PYTHONCOERCECLOCALE"] = "0"
    env["PYTHONUTF8"] = "0"
    env.pop("PYTHONIOENCODING", None)
    return _with_repo_path(env)


def _gbk_stdio_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "gbk"
    env["PYTHONUTF8"] = "0"
    return _with_repo_path(env)


def _run(args: list[str], *, env: dict[str, str], payload: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        _python(*args), cwd=ROOT, env=env, input=payload, capture_output=True, check=False)


def _detail(result: subprocess.CompletedProcess) -> str:
    return (
        f"exit {result.returncode}\n"
        f"stdout:\n{result.stdout.decode('utf-8', 'replace')}\n"
        f"stderr:\n{result.stderr.decode('utf-8', 'replace')}"
    )


def _plan_payload() -> bytes:
    node = {
        "node_id": "n1", "kind": "task", "capability": "doc.write",
        "role": "alpha-trion", "objective": CHINESE,
        "write_scope": ["notes.md"], "acceptance": ["notes.md exists"],
        "verifiers": ["scope_guard"],
    }
    return json.dumps({
        "node": node, "host_session_id": "parent",
        "objective": CHINESE, "session_title": CHINESE,
    }, ensure_ascii=False).encode("utf-8")


class Utf8RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(CHINESE, "\u4fee\u590d\u767b\u5f55\u9875\u9762\u7684\u9519\u8bef")

    def _assert_ascii_locale(self, env: dict[str, str]) -> None:
        result = _run(["-c",
                       "import locale,sys; "
                       "print(locale.getpreferredencoding(False)); "
                       "print(int(sys.flags.utf8_mode))"], env=env)
        self.assertEqual(result.returncode, 0, _detail(result))
        encoding, mode = result.stdout.decode("ascii").split()
        self.assertEqual(mode, "0")
        self.assertNotIn(
            "utf", encoding.lower(),
            "could not force a non-UTF-8 default encoding "
            f"({encoding}); a bare read_text() would not fail on this host")

    def test_host_bridge_stdio_round_trips_chinese_when_stdio_is_gbk(self):
        env = _gbk_stdio_env()
        probe = _run(["-c", "import sys; print(sys.stdin.encoding)"], env=env)
        self.assertEqual(probe.returncode, 0, _detail(probe))
        self.assertEqual(probe.stdout.decode("ascii").strip().lower(), "gbk")
        with tempfile.TemporaryDirectory(prefix="cybertron-utf8-") as temporary:
            result = _run(
                ["-m", "cybertron.host_v6_cli", "plan", "--project", temporary],
                env=env, payload=_plan_payload())
            self.assertEqual(result.returncode, 0, _detail(result))
            self.assertNotIn(b"Traceback", result.stderr)
            self.assertIn(CHINESE.encode("utf-8"), result.stdout)
            body = json.loads(result.stdout.decode("utf-8"))
            self.assertEqual(body["title"], CHINESE)
            self.assertEqual(body["nodes"][0]["objective"], CHINESE)
            self.assertNotIn("error", body)

    def test_chinese_run_files_round_trip_under_ascii_locale(self):
        env = _ascii_locale_env()
        self._assert_ascii_locale(env)
        with tempfile.TemporaryDirectory(prefix="cybertron-utf8-") as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir()
            result = _run(
                ["-m", "cybertron.host_v6_cli", "plan", "--project", str(project)],
                env=env, payload=_plan_payload())
            self.assertEqual(result.returncode, 0, _detail(result))
            body = json.loads(result.stdout.decode("utf-8"))
            self.assertEqual(body["title"], CHINESE)
            self.assertEqual(body["nodes"][0]["objective"], CHINESE)
            run_dir = Path(body["run_dir"])
            for name in ("plan.json", "events.jsonl", "run.json"):
                raw = (run_dir / name).read_bytes()
                self.assertIn(CHINESE.encode("utf-8"), raw, name)
                self.assertNotIn(CHINESE.encode("gbk"), raw, name)
            plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
            self.assertEqual(plan["nodes"][0]["objective"], CHINESE)
            meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["title"], CHINESE)
            events = [json.loads(line) for line in
                      (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines() if line]
            created = next(event for event in events if event["type"] == "plan.created")
            self.assertEqual(created["request"], CHINESE)
            self.assertEqual(created["title"], CHINESE)

            state = _run(
                ["-m", "cybertron.host_v6_cli", "state", "--project", str(project)],
                env=env, payload=json.dumps({"run_id": body["run_id"]}).encode("ascii"))
            self.assertEqual(state.returncode, 0, _detail(state))
            again = json.loads(state.stdout.decode("utf-8"))
            self.assertEqual(again["title"], CHINESE)
            self.assertEqual(again["nodes"][0]["objective"], CHINESE)

            script = root / "read_v6.py"
            script.write_bytes(_V6_READ.encode("ascii"))
            read = _run([str(script), str(project)], env=env)
            self.assertEqual(read.returncode, 0, _detail(read))
            self.assertEqual(read.stdout, b"ok\n")

    def test_runstore_events_round_trip_under_ascii_locale(self):
        env = _ascii_locale_env()
        self._assert_ascii_locale(env)
        with tempfile.TemporaryDirectory(prefix="cybertron-utf8-") as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            script = root / "read_events.py"
            script.write_bytes(_RUNSTORE.encode("ascii"))
            result = _run([str(script), str(workspace)], env=env)
            self.assertEqual(result.returncode, 0, _detail(result))
            self.assertEqual(result.stdout, b"ok\n")


if __name__ == "__main__":
    unittest.main()
