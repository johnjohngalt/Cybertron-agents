import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from cybertron.host_v6 import HostBridgeError, V6HostBridge


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def _init_repo(project: Path) -> None:
    _git(project, "init")
    _git(project, "config", "user.name", "Tester")
    _git(project, "config", "user.email", "tester@example.com")
    (project / "src").mkdir()
    (project / "src" / "a.py").write_text("VALUE = 1\n", encoding="utf-8")
    (project / "src" / "b.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(project, "add", ".")
    _git(project, "commit", "-m", "initial")


@unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                 "MacOSSandboxRunner denies /dev for git; verified in host unittest suite")
class WorktreeV6Tests(unittest.TestCase):
    def test_parallel_writers_isolate_worktrees_and_mr_approval_merges_or_keeps_branch(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _init_repo(project)
            (project / ".cybertron").mkdir(parents=True, exist_ok=True)
            (project / ".cybertron" / "project.json").write_text('{"governance_mode": "strict"}', encoding="utf-8")
            bridge = V6HostBridge(project)
            state = bridge.plan([
                {
                    "node_id": "w1", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update a.py", "write_scope": ["src/a.py"],
                    "acceptance": ["a.py updated"], "verifiers": ["scope_guard"],
                },
                {
                    "node_id": "w2", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update b.py", "write_scope": ["src/b.py"],
                    "acceptance": ["b.py updated"], "verifiers": ["scope_guard"],
                },
            ], "ses-wt-1", objective="Parallel writers", slug="parallel-wt")
            self.assertEqual(state["ready_nodes"], ["w1", "w2"])

            b1 = bridge.before(state["run_id"], "w1", "solus-prime", state["nodes"][0]["card"], "call-w1")
            b2 = bridge.before(state["run_id"], "w2", "solus-prime", state["nodes"][1]["card"], "call-w2")
            self.assertIn("worktree_path", b1)
            self.assertIn("worktree_path", b2)
            wt1 = Path(b1["worktree_path"])
            wt2 = Path(b2["worktree_path"])
            self.assertNotEqual(wt1, wt2)
            self.assertTrue(wt1.is_dir() and wt2.is_dir())

            bridge.after(state["run_id"], "call-w1", b1["token"], "child-w1", "completed", 5)
            bridge.bind(state["run_id"], "call-w1", b1["token"], "child-w1", ["src/a.py"])
            bridge.after(state["run_id"], "call-w2", b2["token"], "child-w2", "completed", 5)
            bridge.bind(state["run_id"], "call-w2", b2["token"], "child-w2", ["src/b.py"])

            # Edit inside worktrees; also attempt an out-of-scope write in wt1.
            (wt1 / "src" / "a.py").write_text("VALUE = 10\n", encoding="utf-8")
            (wt1 / "src" / "b.py").write_text("ILLEGAL = 999\n", encoding="utf-8")
            (wt2 / "src" / "b.py").write_text("VALUE = 20\n", encoding="utf-8")

            f1 = bridge.finish(state["run_id"], b1["token"], "child-w1", call_id="call-w1")
            # Loop 1 auto-queues retry_node on first write_scope violation when max_attempts=2.
            self.assertEqual(f1["nodes"][0]["status"], "pending")
            self.assertIn("write_scope violation", f1["repair_feedback"]["w1"])
            self.assertFalse(wt1.exists())
            b1_retry = bridge.before(state["run_id"], "w1", "solus-prime", state["nodes"][0]["card"], "call-w1-r2")
            wt1_retry = Path(b1_retry["worktree_path"])
            bridge.after(state["run_id"], "call-w1-r2", b1_retry["token"], "child-w1-r2", "completed", 5)
            bridge.bind(state["run_id"], "call-w1-r2", b1_retry["token"], "child-w1-r2", ["src/a.py"])
            (wt1_retry / "src" / "a.py").write_text("VALUE = 10\n", encoding="utf-8")

            f1_ok = bridge.finish(state["run_id"], b1_retry["token"], "child-w1-r2", call_id="call-w1-r2")
            f2_ok = bridge.finish(state["run_id"], b2["token"], "child-w2", call_id="call-w2")
            self.assertEqual(len(f2_ok["pending_merges"]), 2)
            # Main workspace is still untouched while waiting for MR approval.
            self.assertEqual((project / "src" / "a.py").read_text(), "VALUE = 1\n")
            self.assertEqual((project / "src" / "b.py").read_text(), "VALUE = 2\n")
            self.assertEqual(f2_ok["next_actions"][0]["tool"], "cy_worktree_merge")

            # Approve w1 MR -> merges into main and deletes temp branch/worktree.
            m1 = bridge.worktree_merge(state["run_id"], "w1", "merge", via="test")
            self.assertEqual(m1["merge_result"]["status"], "merged")
            self.assertEqual((project / "src" / "a.py").read_text(), "VALUE = 10\n")
            self.assertFalse(wt1_retry.exists())

            # Decline w2 MR -> keeps branch, removes worktree, main b.py untouched.
            m2 = bridge.worktree_merge(state["run_id"], "w2", "keep_branch", via="test")
            self.assertEqual(m2["merge_result"]["status"], "branch_preserved")
            self.assertEqual((project / "src" / "b.py").read_text(), "VALUE = 2\n")
            self.assertFalse(wt2.exists())
            self.assertEqual(m2["pending_merges"], [])
            self.assertEqual(len(m2["preserved_branches"]), 1)
            self.assertTrue(all(item["status"] == "completed" for item in m2["nodes"]))
            branches = _git(project, "branch", "--list", m2["preserved_branches"][0]["branch"])
            self.assertIn(m2["preserved_branches"][0]["branch"], branches)

    def test_merge_conflict_aborts_cleanly_and_routes_to_replanning(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _init_repo(project)
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "worktree_isolation": "always",
                "worktree_merge_mode": "ask",
            }))
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "w1", "kind": "task", "capability": "code.write", "role": "solus-prime",
                "objective": "Update a.py", "write_scope": ["src/a.py"],
                "acceptance": ["a.py updated"], "verifiers": ["scope_guard"],
            }, "ses-conflict", objective="Conflict test", slug="conflict")

            b1 = bridge.before(state["run_id"], "w1", "solus-prime", state["card"], "call-c1")
            wt1 = Path(b1["worktree_path"])
            bridge.after(state["run_id"], "call-c1", b1["token"], "child-c1", "completed", 5)
            bridge.bind(state["run_id"], "call-c1", b1["token"], "child-c1", ["src/a.py"])
            (wt1 / "src" / "a.py").write_text("VALUE = 100\n", encoding="utf-8")
            bridge.finish(state["run_id"], b1["token"], "child-c1", call_id="call-c1")

            # Introduce a conflicting commit on main before approving merge.
            (project / "src" / "a.py").write_text("VALUE = 999\n", encoding="utf-8")
            _git(project, "add", "src/a.py")
            _git(project, "commit", "-m", "main edit")

            res = bridge.worktree_merge(state["run_id"], "w1", "merge", via="test")
            self.assertEqual(res["merge_result"]["status"], "conflict")
            self.assertEqual((project / "src" / "a.py").read_text(), "VALUE = 999\n")
            self.assertEqual(_git(project, "status", "--porcelain", "src/a.py"), "")
            self.assertEqual(res["next_actions"][0]["agent"], "thirteenth")

    def test_auto_and_manual_merge_modes_and_non_git_degradation(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _init_repo(project)
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "worktree_isolation": "always",
                "worktree_merge_mode": "auto",
            }))
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "w1", "kind": "task", "capability": "code.write", "role": "solus-prime",
                "objective": "Update a.py", "write_scope": ["src/a.py"],
                "acceptance": ["a.py updated"], "verifiers": ["scope_guard"],
            }, "ses-auto", objective="Auto merge", slug="auto-wt")
            b1 = bridge.before(state["run_id"], "w1", "solus-prime", state["card"], "call-a1")
            wt1 = Path(b1["worktree_path"])
            bridge.after(state["run_id"], "call-a1", b1["token"], "child-a1", "completed", 5)
            bridge.bind(state["run_id"], "call-a1", b1["token"], "child-a1", ["src/a.py"])
            (wt1 / "src" / "a.py").write_text("VALUE = 42\n", encoding="utf-8")
            done = bridge.finish(state["run_id"], b1["token"], "child-a1", call_id="call-a1")
            self.assertEqual(done["nodes"][0]["status"], "completed")
            self.assertEqual(done["pending_merges"], [])
            self.assertEqual((project / "src" / "a.py").read_text(), "VALUE = 42\n")
            self.assertFalse(wt1.exists())

            # Manual mode keeps independent branch without popping MR.
            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "worktree_isolation": "always",
                "worktree_merge_mode": "manual",
            }))
            state_m = bridge.plan({
                "node_id": "wm", "kind": "task", "capability": "code.write", "role": "solus-prime",
                "objective": "Update b.py", "write_scope": ["src/b.py"],
                "acceptance": ["b.py updated"], "verifiers": ["scope_guard"],
            }, "ses-manual", objective="Manual merge", slug="manual-wt")
            bm = bridge.before(state_m["run_id"], "wm", "solus-prime", state_m["card"], "call-m1")
            wtm = Path(bm["worktree_path"])
            bridge.after(state_m["run_id"], "call-m1", bm["token"], "child-m1", "completed", 5)
            bridge.bind(state_m["run_id"], "call-m1", bm["token"], "child-m1", ["src/b.py"])
            (wtm / "src" / "b.py").write_text("VALUE = 88\n", encoding="utf-8")
            done_m = bridge.finish(state_m["run_id"], bm["token"], "child-m1", call_id="call-m1")
            self.assertEqual(done_m["nodes"][0]["status"], "completed")
            self.assertEqual(done_m["pending_merges"], [])
            self.assertEqual(len(done_m["preserved_branches"]), 1)
            self.assertEqual((project / "src" / "b.py").read_text(), "VALUE = 2\n")
            self.assertFalse(wtm.exists())

            # Non-git directory gracefully degrades.
            with tempfile.TemporaryDirectory() as plain_dir:
                plain = Path(plain_dir).resolve()
                (plain / "src").mkdir()
                (plain / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
                plain_bridge = V6HostBridge(plain)
                plain_state = plain_bridge.plan({
                    "node_id": "w1", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update a.py", "write_scope": ["src/a.py"],
                    "acceptance": ["updated"], "verifiers": ["scope_guard"],
                }, "ses-plain", objective="Plain")
                pb = plain_bridge.before(plain_state["run_id"], "w1", "solus-prime", plain_state["card"], "call-p1")
                self.assertNotIn("worktree_path", pb)

    def test_parallel_solus_nodes_with_colliding_sanitized_ids_keep_distinct_worktrees(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _init_repo(project)
            bridge = V6HostBridge(project)
            long_prefix = "solus-feature-implementation-module-boundary-check"
            long_id_1 = f"{long_prefix}-part-one"
            long_id_2 = f"{long_prefix}-part-two"
            state = bridge.plan([
                {
                    "node_id": "feat:auth", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update a.py", "write_scope": ["src/a.py"],
                },
                {
                    "node_id": "feat/auth", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update b.py", "write_scope": ["src/b.py"],
                },
                {
                    "node_id": long_id_1, "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update c.py", "write_scope": ["src/c.py"],
                },
                {
                    "node_id": long_id_2, "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Update d.py", "write_scope": ["src/d.py"],
                },
            ], "ses-wt-collide", objective="Colliding node IDs", slug="wt-collide")

            nodes_by_id = {n["node_id"]: n for n in state["nodes"]}
            b1 = bridge.before(state["run_id"], "feat:auth", "solus-prime", nodes_by_id["feat:auth"]["card"], "c1")
            b2 = bridge.before(state["run_id"], "feat/auth", "solus-prime", nodes_by_id["feat/auth"]["card"], "c2")
            b3 = bridge.before(state["run_id"], long_id_1, "solus-prime", nodes_by_id[long_id_1]["card"], "c3")
            b4 = bridge.before(state["run_id"], long_id_2, "solus-prime", nodes_by_id[long_id_2]["card"], "c4")

            paths = [Path(b["worktree_path"]) for b in (b1, b2, b3, b4)]
            self.assertEqual(len(set(paths)), 4)
            for wt in paths:
                self.assertTrue(wt.is_dir())
                self.assertLessEqual(len(wt.name), 48)


if __name__ == "__main__":
    unittest.main()
