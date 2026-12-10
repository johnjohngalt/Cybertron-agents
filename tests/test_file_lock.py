"""Cross-process advisory locks, including the non-blocking run writer."""

import ast
import importlib
import itertools
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import cybertron.file_lock as file_lock_module
from cybertron.file_lock import exclusive_lock
from cybertron.runstore import RunLocked, RunStore


ROOT = Path(__file__).resolve().parent.parent

_HOLD = """\
import os, sys, time
from pathlib import Path
from cybertron.file_lock import exclusive_lock
path, ready, release, action = sys.argv[1:5]
with Path(path).open("a+b") as handle:
    with exclusive_lock(handle, blocking=True):
        Path(ready).write_text("held", encoding="utf-8")
        if action == "exit":
            os._exit(0)
        deadline = time.time() + 30
        while not Path(release).exists():
            if time.time() > deadline:
                raise SystemExit("timed out waiting for release")
            time.sleep(0.05)
"""

_WAIT = """\
import sys
from pathlib import Path
from cybertron.file_lock import exclusive_lock
path, started, acquired = sys.argv[1:4]
Path(started).write_text("started", encoding="utf-8")
with Path(path).open("a+b") as handle:
    with exclusive_lock(handle, blocking=True):
        Path(acquired).write_text("acquired", encoding="utf-8")
"""

_HOLD_WRITER = """\
import sys, time
from pathlib import Path
from cybertron.runstore import RunStore
workspace, run_id, ready, release = sys.argv[1:5]
store = RunStore(Path(workspace))
directory, _metadata = store._locate(run_id)
with store._writer(directory):
    Path(ready).write_text("held", encoding="utf-8")
    deadline = time.time() + 30
    while not Path(release).exists():
        if time.time() > deadline:
            raise SystemExit("timed out waiting for release")
        time.sleep(0.05)
"""


def _top_level_imports(path: Path) -> list:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
    return found


class FileLockTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="cybertron-file-lock-")
        self.addCleanup(self.scratch.cleanup)
        self.dir = Path(self.scratch.name)
        self.procs = []
        self.addCleanup(self._stop_procs)

    def _stop_procs(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def _spawn(self, script, *args):
        proc = subprocess.Popen(
            [sys.executable, "-c", script, *map(str, args)],
            cwd=ROOT,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.procs.append(proc)
        return proc

    def _wait_until(self, path: Path, proc=None, timeout=10):
        deadline = time.time() + timeout
        while not path.exists():
            if proc is not None and proc.poll() is not None:
                stdout, stderr = proc.communicate()
                self.fail(f"{path.name} missing; process exited {proc.returncode}\n{stdout}\n{stderr}")
            if time.time() > deadline:
                self.fail(f"timed out waiting for {path.name}")
            time.sleep(0.02)

    def _finish(self, proc, timeout=10):
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            self.fail(f"process timed out\n{stdout}\n{stderr}")
        self.assertEqual(proc.returncode, 0, f"stdout={stdout}\nstderr={stderr}")

    def test_runtime_modules_do_not_import_fcntl(self):
        for name in ("host_v6.py", "runstore.py", "sessions.py", "file_lock.py"):
            imported = _top_level_imports(ROOT / "cybertron" / name)
            self.assertNotIn("fcntl", imported, name)

    def test_same_process_second_open_conflicts_until_unlock(self):
        path = self.dir / "lock"
        with path.open("a+b") as first:
            with exclusive_lock(first, blocking=False):
                with path.open("a+b") as second:
                    with self.assertRaises(BlockingIOError):
                        with exclusive_lock(second, blocking=False):
                            pass
        with path.open("a+b") as third:
            with exclusive_lock(third, blocking=False):
                pass

    def test_text_mode_handle_locks_and_unlocks(self):
        # host_v6 opens the run lock in text append mode.
        path = self.dir / "text.lock"
        with path.open("a", encoding="utf-8") as handle:
            with exclusive_lock(handle):
                pass
        with path.open("a", encoding="utf-8") as handle:
            with exclusive_lock(handle, blocking=False):
                pass

    def test_nonblocking_exclusive_across_processes(self):
        path = self.dir / "lock"
        path.touch()
        ready = self.dir / "ready"
        release = self.dir / "release"
        holder = self._spawn(_HOLD, path, ready, release, "stay")
        self._wait_until(ready, holder)
        with path.open("a+b") as handle:
            with self.assertRaises(BlockingIOError):
                with exclusive_lock(handle, blocking=False):
                    pass
        release.write_text("go", encoding="utf-8")
        self._finish(holder)
        with path.open("a+b") as handle:
            with exclusive_lock(handle, blocking=False):
                pass

    def test_blocking_waits_until_the_holder_unlocks(self):
        path = self.dir / "lock"
        path.touch()
        ready = self.dir / "ready"
        release = self.dir / "release"
        started = self.dir / "started"
        acquired = self.dir / "acquired"
        holder = self._spawn(_HOLD, path, ready, release, "stay")
        self._wait_until(ready, holder)
        waiter = self._spawn(_WAIT, path, started, acquired)
        self._wait_until(started, waiter)
        time.sleep(0.3)
        self.assertFalse(acquired.exists())
        self.assertIsNone(holder.poll())
        release.write_text("go", encoding="utf-8")
        self._finish(holder)
        self._wait_until(acquired, waiter)
        self._finish(waiter)

    def test_lock_released_when_holder_exits_without_unlock(self):
        path = self.dir / "lock"
        path.touch()
        ready = self.dir / "ready"
        holder = self._spawn(_HOLD, path, ready, self.dir / "unused", "exit")
        self._wait_until(ready, holder)
        self._finish(holder)
        with path.open("a+b") as handle:
            with exclusive_lock(handle, blocking=False):
                pass

    def test_contended_writer_raises_runlocked_and_then_proceeds(self):
        if os.environ.get("CYBERTRON_SANDBOX"):
            numbers = itertools.count(1)
            patcher = patch("cybertron.runstore.uuid.uuid4",
                            side_effect=lambda: uuid.UUID(int=next(numbers)))
            patcher.start()
            self.addCleanup(patcher.stop)
        workspace = self.dir / "workspace"
        workspace.mkdir()
        (workspace / "opencode.jsonc").write_text('{"default_agent":"prima"}\n', encoding="utf-8")
        store = RunStore(workspace)
        run_id = store.create("锁竞争")["run_id"]
        directory, _metadata = store._locate(run_id)
        with self.assertRaises(BlockingIOError):
            with store._writer(directory):
                raise BlockingIOError(11, "from the critical section")
        ready = self.dir / "writer.ready"
        release = self.dir / "writer.release"
        holder = self._spawn(_HOLD_WRITER, workspace, run_id, ready, release)
        self._wait_until(ready, holder)
        with self.assertRaises(RunLocked):
            store.transition(run_id, "stage.started", lambda ledger: ledger.start_step(1), stage_id=1)
        release.write_text("go", encoding="utf-8")
        self._finish(holder)
        result = store.transition(run_id, "stage.started", lambda ledger: ledger.start_step(1), stage_id=1)
        self.assertEqual(result["event_seq"], 2)

    def test_windows_lock_matches_flock_conflict_and_retries(self):
        """msvcrt is absent on Linux; a stand-in still exercises the Windows path.

        The stand-in grants every byte lock, which is the re-entrant case that
        would let a nested writer through. The helper must still raise
        BlockingIOError for a second open, retry a blocking wait without
        LK_LOCK, and put the handle position back.
        """
        fake = types.ModuleType("msvcrt")
        fake.LK_NBLCK = 1
        fake.LK_LOCK = 2
        fake.LK_UNLCK = 3
        calls = []
        fail_remaining = {"n": 0}

        def locking(fd, mode, nbytes):
            calls.append((mode, nbytes, os.lseek(fd, 0, os.SEEK_CUR)))
            if mode == fake.LK_UNLCK:
                return None
            if mode == fake.LK_LOCK:
                raise AssertionError("LK_LOCK gives up after about 10s and must not be used")
            if fail_remaining["n"]:
                fail_remaining["n"] -= 1
                raise OSError(13, "Permission denied")
            return None

        fake.locking = locking
        real_platform = sys.platform
        original_sleep = time.sleep
        sys.platform = "win32"
        sys.modules["msvcrt"] = fake
        windows = None
        try:
            windows = importlib.reload(file_lock_module)
            windows.time.sleep = lambda _seconds: None
            path = self.dir / "win.lock"
            path.write_bytes(b"x")
            with path.open("a+b") as first:
                self.assertEqual(first.tell(), 1)
                with windows.exclusive_lock(first, blocking=False):
                    self.assertEqual(first.tell(), 1)
                    with path.open("a+b") as second:
                        with self.assertRaises(BlockingIOError):
                            with windows.exclusive_lock(second, blocking=False):
                                pass
                self.assertEqual(first.tell(), 1)
            self.assertIn((fake.LK_NBLCK, 1, 0), calls)
            self.assertIn((fake.LK_UNLCK, 1, 0), calls)
            self.assertNotIn(fake.LK_LOCK, [mode for mode, _nbytes, _pos in calls])

            fail_remaining["n"] = 1
            with path.open("a+b") as handle:
                with self.assertRaises(BlockingIOError):
                    with windows.exclusive_lock(handle, blocking=False):
                        pass

            fail_remaining["n"] = 2
            before = len(calls)
            with path.open("a+b") as handle:
                with windows.exclusive_lock(handle, blocking=True):
                    pass
            lock_calls = [item for item in calls[before:] if item[0] == fake.LK_NBLCK]
            self.assertEqual(len(lock_calls), 3)
        finally:
            time.sleep = original_sleep
            sys.platform = real_platform
            sys.modules.pop("msvcrt", None)
            if windows is not None:
                importlib.reload(file_lock_module)


if __name__ == "__main__":
    unittest.main()
