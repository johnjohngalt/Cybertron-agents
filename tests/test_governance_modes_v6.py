import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybertron.gates import DiffFacts, Risk
from cybertron.graph import GraphRejected, PlanGraph, PlanNode
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.profiles import run_check
from cybertron.project_config import ProjectConfigError, load_project_config


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    return res.stdout.strip()


class GovernanceModesV6Tests(unittest.TestCase):
    def test_governance_mode_defaults_and_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            default_cfg = load_project_config(project)
            self.assertEqual(default_cfg.governance_mode, "light")
            self.assertEqual(default_cfg.worktree_merge_mode, "auto")
            self.assertTrue(default_cfg.is_light)

            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(json.dumps({"governance_mode": "standard"}))
            standard_cfg = load_project_config(project)
            self.assertEqual(standard_cfg.governance_mode, "standard")
            self.assertEqual(standard_cfg.worktree_merge_mode, "auto")
            self.assertTrue(standard_cfg.is_standard)

            (project / ".cybertron" / "project.json").write_text(json.dumps({"governance_mode": "strict"}))
            strict_cfg = load_project_config(project)
            self.assertEqual(strict_cfg.governance_mode, "strict")
            self.assertEqual(strict_cfg.worktree_merge_mode, "ask")
            self.assertTrue(strict_cfg.is_strict)

            (project / ".cybertron" / "project.json").write_text(json.dumps({"governance_mode": "ultra"}))
            with self.assertRaises(ProjectConfigError):
                load_project_config(project)

    def test_light_mode_allows_combined_code_and_test_writes_while_blocking_hard_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "fix",
                "capability": "code.write",
                "role": "solus-prime",
                "objective": "Fix code and update unit test",
                "write_scope": ["src/app.py", "tests/test_app.py"],
            }, "ses-light-1")
            self.assertEqual(state["governance_mode"], "light")
            self.assertEqual(state["ready_nodes"], ["fix"])
            self.assertEqual(state["nodes"][0]["kind"], "task")
            self.assertEqual(state["nodes"][0]["acceptance"], ["Fix code and update unit test"])

            for protected in (".git/config", ".opencode/agents/prima.md", ".cybertron/project.json", "cybertron/registry.py"):
                with self.subTest(protected=protected):
                    with self.assertRaises(HostBridgeError):
                        bridge.plan({
                            "node_id": "bad",
                            "capability": "code.write",
                            "role": "solus-prime",
                            "objective": "Touch protected path",
                            "write_scope": [protected],
                        }, "ses-light-bad")

            with self.assertRaises(HostBridgeError):
                bridge.plan({
                    "node_id": "ext",
                    "capability": "code.write",
                    "role": "solus-prime",
                    "objective": "Write outside project",
                    "write_scope": ["/tmp/outside.py"],
                }, "ses-light-ext")

    def test_adaptive_gates_respect_governance_tiers_and_hardware_redlines(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / "pyproject.toml").write_text('[project]\nname = "demo"\n')
            bridge = V6HostBridge(project)

            interface_facts = DiffFacts(("src/a.py", "lib/b.py"), 250, ("lib", "src"), False, False, False)
            firmware_facts = DiffFacts(("firmware/main.c",), 10, ("firmware",), False, True, False)
            device_facts = DiffFacts(("firmware/main.c",), 10, ("firmware",), False, True, True)

            light_iface = bridge._adaptive_gates(Risk.INTERFACE)
            self.assertEqual(light_iface, {"test"})
            self.assertEqual(bridge._adaptive_gates(Risk.FIRMWARE), {"test", "review.l2.full", "accept"})
            self.assertEqual(bridge._adaptive_gates(Risk.DEVICE), {"test", "review.l2.full", "accept"})

            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(json.dumps({"governance_mode": "standard"}))
            self.assertEqual(bridge._adaptive_gates(Risk.INTERFACE), {"test", "review.l2.light"})
            self.assertEqual(bridge._adaptive_gates(Risk.FIRMWARE), {"test", "review.l2.full", "accept"})

            (project / ".cybertron" / "project.json").write_text(json.dumps({"governance_mode": "strict"}))
            self.assertEqual(bridge._adaptive_gates(Risk.INTERFACE), {"test", "review.l2.full", "accept"})
            self.assertEqual(interface_facts.changed_lines, 250)
            self.assertTrue(firmware_facts.firmware and device_facts.device_operation)

    def test_in_place_check_runs_without_copytree_and_produces_real_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / "pyproject.toml").write_text('[project]\nname = "inplace"\n')
            (project / "tests").mkdir()
            (project / "tests" / "test_ok.py").write_text(
                "import unittest\nclass Ok(unittest.TestCase):\n"
                "    def test_pass(self): self.assertEqual(2 + 2, 4)\n",
                encoding="utf-8",
            )
            with patch("cybertron.profiles._copy_project", side_effect=AssertionError("copytree must not run")):
                result = run_check(project, "test", in_place=True)
            self.assertEqual(result["status"], "pass")
            self.assertEqual(result["profile"], "python")
            receipt = result["receipts"][0]
            self.assertEqual(receipt["source"], "tool")
            self.assertEqual(receipt["exit"], 0)
            self.assertEqual(len(receipt["sha256"]), 64)
            self.assertEqual(hashlib.sha256(receipt["output"].encode()).hexdigest(), receipt["sha256"])

    def test_light_delete_allows_reversible_project_file_and_blocks_protected(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            temp_file = project / "src" / "draft.txt"
            temp_file.parent.mkdir(parents=True)
            temp_file.write_text("old note\n", encoding="utf-8")

            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "del",
                "capability": "code.write",
                "role": "solus-prime",
                "objective": "Delete draft",
                "write_scope": ["src/draft.txt"],
            }, "ses-del-light")
            res = bridge.delete_path(state["run_id"], "del", str(temp_file))
            self.assertEqual(res["status"], "deleted")
            self.assertIn("git checkout -- src/draft.txt", res["recoverable_hint"])
            self.assertFalse(temp_file.exists())

            (project / ".cybertron" / "project.json").write_text(json.dumps({"governance_mode": "strict"}))
            temp_file.write_text("strict note\n", encoding="utf-8")
            strict_res = bridge.delete_path(state["run_id"], "del", str(temp_file))
            self.assertEqual(strict_res["status"], "needs_grant")
            self.assertEqual(strict_res["kind"], "dangerous.confirm")
            self.assertTrue(temp_file.exists())

            with self.assertRaises(HostBridgeError):
                bridge.delete_path(state["run_id"], "del", str(project / ".cybertron" / "project.json"))

    def test_external_scope_and_danger_empty_scope_writer_binding_and_plan_review(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            ext_dir = project.parent / f"{project.name}-ext"
            ext_dir.mkdir()
            try:
                ext_a = str(ext_dir / "a.md")
                ext_b = str(ext_dir / "b.md")
                bridge = V6HostBridge(project)
                state = bridge.plan([
                    {
                        "node_id": "e1", "kind": "task", "capability": "doc.write", "role": "alpha-trion",
                        "objective": "Write ext A1", "external_scope": [ext_a],
                    },
                    {
                        "node_id": "e2", "kind": "task", "capability": "doc.write", "role": "alpha-trion",
                        "objective": "Write ext A2", "external_scope": [ext_a],
                    },
                    {
                        "node_id": "e3", "kind": "task", "capability": "doc.write", "role": "alpha-trion",
                        "objective": "Write ext B", "external_scope": [ext_b],
                    },
                ], "ses-ext-overlap", adaptive_verification=True)
                findings = bridge._plan_review(bridge._graph(state["run_id"]), host="opencode")["findings"]
                self.assertTrue(any(f["code"] == "scope.overlap" and "e1" in f["message"] and "e2" in f["message"]
                                    for f in findings))

                nodes_by_id = {n["node_id"]: n for n in state["nodes"]}
                b1 = bridge.before(state["run_id"], "e1", "alpha-trion", nodes_by_id["e1"]["card"], "call-e1")
                self.assertEqual(b1["status"], "running")
                b3 = bridge.before(state["run_id"], "e3", "alpha-trion", nodes_by_id["e3"]["card"], "call-e3")
                self.assertTrue(b3.get("rejected"))
                self.assertEqual(b3.get("deferred"), "writer_binding")

                danger_state = bridge.plan([
                    {
                        "node_id": "d1", "kind": "task", "capability": "code.write", "role": "solus-prime",
                        "objective": "Task 1",
                    },
                    {
                        "node_id": "d2", "kind": "task", "capability": "code.write", "role": "solus-prime",
                        "objective": "Task 2",
                    },
                ], "ses-danger-empty", access_mode="danger-full-access")
                self.assertEqual(danger_state["ready_nodes"], ["d1"])
            finally:
                for p in ext_dir.iterdir():
                    p.unlink()
                ext_dir.rmdir()

@unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                 "MacOSSandboxRunner denies /dev for git; verified in host unittest suite")
class GovernanceModesGitTests(unittest.TestCase):
    def test_light_parallel_worktrees_auto_merge_and_grant_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            _git(project, "init")
            _git(project, "config", "user.name", "Tester")
            _git(project, "config", "user.email", "tester@example.com")
            (project / "src").mkdir()
            (project / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
            (project / "src" / "b.py").write_text("B = 1\n", encoding="utf-8")
            _git(project, "add", ".")
            _git(project, "commit", "-m", "init")

            bridge = V6HostBridge(project)
            state = bridge.plan([
                {"node_id": "w1", "capability": "code.write", "role": "solus-prime",
                 "objective": "Edit a", "write_scope": ["src/a.py"]},
                {"node_id": "w2", "capability": "code.write", "role": "solus-prime",
                 "objective": "Edit b", "write_scope": ["src/b.py"]},
            ], "ses-auto-wt", objective="Parallel auto merge", slug="light-wt")

            b1 = bridge.before(state["run_id"], "w1", "solus-prime", state["nodes"][0]["card"], "call-1")
            b2 = bridge.before(state["run_id"], "w2", "solus-prime", state["nodes"][1]["card"], "call-2")
            bridge.after(state["run_id"], "call-1", b1["token"], "child-1", "completed", 5)
            bridge.bind(state["run_id"], "call-1", b1["token"], "child-1", ["src/a.py"])
            bridge.after(state["run_id"], "call-2", b2["token"], "child-2", "completed", 5)
            bridge.bind(state["run_id"], "call-2", b2["token"], "child-2", ["src/b.py"])
            (Path(b1["worktree_path"]) / "src" / "a.py").write_text("A = 2\n", encoding="utf-8")
            (Path(b2["worktree_path"]) / "src" / "b.py").write_text("B = 2\n", encoding="utf-8")

            f1 = bridge.finish(state["run_id"], b1["token"], "child-1", call_id="call-1")
            f2 = bridge.finish(state["run_id"], b2["token"], "child-2", call_id="call-2")
            self.assertEqual(f1["pending_merges"], [])
            self.assertEqual(f2["pending_merges"], [])
            self.assertEqual(f2["nodes"][0]["status"], "completed")
            self.assertEqual(f2["nodes"][1]["status"], "completed")
            self.assertEqual((project / "src" / "a.py").read_text(), "A = 2\n")
            self.assertEqual((project / "src" / "b.py").read_text(), "B = 2\n")

            # Grant defaults in light mode: pkg.install -> run, dangerous.confirm -> once.
            g_pkg = bridge.grant_request(state["run_id"], "w1", "pkg.install")
            self.assertEqual(g_pkg["mode"], "run")
            g_danger = bridge.grant_request(state["run_id"], "w1", "dangerous.confirm")
            self.assertEqual(g_danger["mode"], "once")

    def test_completed_planned_verification_run_does_not_resurrect_after_later_edits(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / "pyproject.toml").write_text('[project]\nname = "settled"\n', encoding="utf-8")
            (project / "src").mkdir()
            (project / "src" / "app.py").write_text("VAL = 1\n", encoding="utf-8")
            (project / "tests").mkdir()
            (project / "tests" / "test_app.py").write_text(
                "import unittest\nclass AppTest(unittest.TestCase):\n"
                "    def test_ok(self): self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            bridge = V6HostBridge(project)
            state = bridge.plan([
                {"node_id": "v1", "kind": "verify", "capability": "test.write", "role": "alchemist",
                 "objective": "Run tests", "check_target": "test", "write_scope": [],
                 "acceptance": ["tests pass"], "verifiers": ["scope_guard"], "satisfies": ["t1"]},
                {"node_id": "acc1", "kind": "verify", "capability": "accept", "role": "megatronus",
                 "objective": "Accept", "depends_on": ["v1"], "write_scope": [],
                 "acceptance": ["accepted"], "verifiers": ["scope_guard"], "satisfies": ["acc"]},
            ], "ses-settled", planned_verification=True, host="dsh", intent={
                "goal": "Run tests and accept", "confirmed": True,
                "done": [
                    {"id": "t1", "criterion": "tests pass", "evidence": "test"},
                    {"id": "acc", "criterion": "accepted", "evidence": "receipt"},
                ],
            })
            bridge.review_plan(state["run_id"])
            b1 = bridge.before(state["run_id"], "v1", "alchemist", state["nodes"][0]["card"], "call-v1")
            bridge.after(state["run_id"], "call-v1", b1["token"], "child-v1", "completed", 5)
            bridge.bind(state["run_id"], "call-v1", b1["token"], "child-v1", [])
            bridge.check(state["run_id"], "test", call_id="call-v1", node_id="v1", child_session_id="child-v1")
            after_v1 = bridge.finish(state["run_id"], b1["token"], "child-v1", call_id="call-v1")
            self.assertEqual(after_v1["ready_nodes"], ["acc1"])

            b2 = bridge.before(state["run_id"], "acc1", "megatronus", after_v1["nodes"][1]["card"], "call-acc1")
            bridge.after(state["run_id"], "call-acc1", b2["token"], "child-acc1", "completed", 5)
            bridge.bind(state["run_id"], "call-acc1", b2["token"], "child-acc1", [])
            bridge.verify_acceptance(state["run_id"], "call-acc1", "child-acc1", True, "All checks passed")
            done = bridge.finish(state["run_id"], b2["token"], "child-acc1", call_id="call-acc1")
            self.assertEqual(done["status"], "completed")

            # Simulate a later run editing workspace files: the completed run must stay completed.
            (project / "src" / "app.py").write_text("VAL = 2\n", encoding="utf-8")
            later = bridge.state(state["run_id"])
            self.assertEqual(later["status"], "completed")
            self.assertEqual(later["ready_nodes"], [])


if __name__ == "__main__":
    unittest.main()
