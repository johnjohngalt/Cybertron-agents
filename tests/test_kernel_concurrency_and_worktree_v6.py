import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from cybertron.graph import PlanNode
from cybertron.host_v6 import V6HostBridge
from cybertron.scope_guard import ScopeGuard


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    return res.stdout.strip()


class KernelConcurrencyAndWorktreeTests(unittest.TestCase):
    def test_recover_dispatch_unlocks_orphaned_running_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "n1", "capability": "code.write", "role": "solus-prime",
                "objective": "Write code", "write_scope": ["src/app.py"],
            }, "ses-recover")
            run_id = state["run_id"]
            started = bridge.before(run_id, "n1", "solus-prime", state["nodes"][0]["card"], "call-orphan")
            self.assertEqual(started["status"], "running")

            recovered = bridge.recover_dispatch(run_id, call_id="call-orphan", reason="crash test")
            self.assertEqual(recovered["active_dispatches"], [])
            self.assertNotEqual(recovered["status"], "running")
            self.assertEqual(recovered["nodes"][0]["status"], "cancelled")

    def test_short_run_id_and_slug_resolve_via_state(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "n1", "capability": "doc.write", "role": "alpha-trion",
                "objective": "Write docs", "write_scope": ["README.md"],
            }, "ses-short", slug="custom-slug")
            run_id = state["run_id"]
            self.assertEqual(bridge.state(run_id[:8])["run_id"], run_id)
            self.assertEqual(bridge.state("custom-slug")["run_id"], run_id)

    def test_scope_guard_ignores_new_pycache_and_protects_peer_worktrees(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / "src").mkdir()
            (project / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (project / ".git" / "worktrees" / "peer").mkdir(parents=True)
            (project / ".git" / "worktrees" / "peer" / "HEAD").write_text("ref: refs/heads/p\n", encoding="utf-8")
            (project / ".git" / "config").write_text("ok\n", encoding="utf-8")

            guard = ScopeGuard(project, ("src/**",))
            before = guard.snapshot()
            (project / "src" / "__pycache__").mkdir()
            (project / "src" / "__pycache__" / "a.cpython-313.pyc").write_bytes(b"\x00\x01")
            (project / "src" / "a.py").write_text("x = 2\n", encoding="utf-8")
            report = guard.verify_and_rollback(before)
            self.assertEqual(report.rejected_paths, ())
            self.assertTrue((project / ".git" / "worktrees" / "peer" / "HEAD").is_file())

    def test_delete_path_supports_relative_glob_and_worktree(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / "src").mkdir()
            (project / "src" / "obsolete.py").write_text("old\n", encoding="utf-8")
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "n1", "capability": "code.write", "role": "solus-prime",
                "objective": "Delete file with glob", "write_scope": ["src/**"],
            }, "ses-del-rel")
            res = bridge.delete_path(state["run_id"], "n1", "src/obsolete.py")
            self.assertEqual(res["status"], "deleted")
            self.assertFalse((project / "src" / "obsolete.py").exists())


@unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                 "MacOSSandboxRunner denies /dev for git; verified in host unittest suite")
class KernelWorktreeLifecycleTests(unittest.TestCase):
    def test_parallel_worktree_preserves_firmware_risk_and_strict_pending_merges(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _git(project, "init")
            _git(project, "config", "user.name", "Tester")
            _git(project, "config", "user.email", "tester@example.com")
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text('{"governance_mode": "light", "worktree_merge_mode": "auto"}')
            (project / "firmware").mkdir()
            (project / "firmware" / "hal.c").write_text("int x = 1;\n", encoding="utf-8")
            (project / "docs").mkdir()
            (project / "docs" / "notes.md").write_text("# Old\n", encoding="utf-8")
            _git(project, "add", ".")
            _git(project, "commit", "-m", "init")

            bridge = V6HostBridge(project)
            state = bridge.plan([
                {"node_id": "fw", "capability": "code.write", "role": "solus-prime",
                 "objective": "Edit firmware", "write_scope": ["firmware/hal.c"]},
                {"node_id": "doc", "capability": "doc.write", "role": "alpha-trion",
                 "objective": "Edit doc", "write_scope": ["docs/notes.md"]},
            ], "ses-fw-agg", adaptive_verification=True)
            run_id = state["run_id"]
            b_fw = bridge.before(run_id, "fw", "solus-prime", state["nodes"][0]["card"], "call-fw")
            b_doc = bridge.before(run_id, "doc", "alpha-trion", state["nodes"][1]["card"], "call-doc")
            bridge.after(run_id, "call-fw", b_fw["token"], "child-fw", "completed", 5)
            bridge.bind(run_id, "call-fw", b_fw["token"], "child-fw", ["firmware/hal.c"])
            bridge.after(run_id, "call-doc", b_doc["token"], "child-doc", "completed", 5)
            bridge.bind(run_id, "call-doc", b_doc["token"], "child-doc", ["docs/notes.md"])

            (Path(b_fw["worktree_path"]) / "firmware" / "hal.c").write_text("int x = 2;\n", encoding="utf-8")
            (Path(b_doc["worktree_path"]) / "docs" / "notes.md").write_text("# New\n", encoding="utf-8")
            bridge.finish(run_id, b_fw["token"], "child-fw", call_id="call-fw")
            final = bridge.finish(run_id, b_doc["token"], "child-doc", call_id="call-doc")
            self.assertEqual(final["verification_scope"]["risk"], "firmware")
            self.assertIn("accept", final["required_gates"])

    def test_single_node_strict_pending_merge_does_not_complete_and_deletes_merge(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _git(project, "init")
            _git(project, "config", "user.name", "Tester")
            _git(project, "config", "user.email", "tester@example.com")
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(
                '{"governance_mode": "strict", "worktree_isolation": "always"}'
            )
            (project / "src").mkdir()
            (project / "src" / "remove_me.py").write_text("bye\n", encoding="utf-8")
            _git(project, "add", ".")
            _git(project, "commit", "-m", "init")

            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "del", "kind": "task", "capability": "code.write", "role": "solus-prime",
                "objective": "Delete unused file", "write_scope": ["src/**"],
                "acceptance": ["file removed"], "verifiers": ["scope_guard"],
            }, "ses-single-mr")
            run_id = state["run_id"]
            b = bridge.before(run_id, "del", "solus-prime", state["nodes"][0]["card"], "call-del")
            bridge.after(run_id, "call-del", b["token"], "child-del", "completed", 5)
            bridge.bind(run_id, "call-del", b["token"], "child-del", ["src/**"])
            (Path(b["worktree_path"]) / "src" / "remove_me.py").unlink()
            fin = bridge.finish(run_id, b["token"], "child-del", call_id="call-del")
            self.assertEqual(fin["status"], "blocked")
            self.assertEqual(len(fin["pending_merges"]), 1)
            self.assertTrue((project / "src" / "remove_me.py").exists())

            merged = bridge.worktree_merge(run_id, "del", "merge", approver="human", via="test")
            self.assertEqual(merged["status"], "completed")
            self.assertFalse((project / "src" / "remove_me.py").exists())


if __name__ == "__main__":
    unittest.main()
