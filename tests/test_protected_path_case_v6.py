import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybertron.access import hard_denied
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.graph import PlanNode
from cybertron.scope_guard import ScopeGuard, ScopeGuardError, _is_protected_git_worktree_path


class ProtectedPathCaseTests(unittest.TestCase):
    def test_hard_denied_folds_case_only_on_case_insensitive_platforms(self):
        self.assertTrue(hard_denied(".git/config"))
        self.assertTrue(hard_denied(".cybertron/project.json"))
        self.assertTrue(hard_denied("cybertron/registry.py"))
        self.assertFalse(hard_denied(".GIT/config"))
        self.assertFalse(hard_denied(".Cybertron/project.json"))
        self.assertFalse(hard_denied(".Cybertron/runs/r1"))
        self.assertFalse(hard_denied("Cybertron/Registry.py"))
        self.assertFalse(hard_denied("src/app.py"))
        with patch("cybertron.access.fs_is_case_insensitive", return_value=True):
            self.assertTrue(hard_denied(".GIT/config"))
            self.assertTrue(hard_denied(".Git/HEAD"))
            self.assertTrue(hard_denied(".Opencode/agents/prima.md"))
            self.assertTrue(hard_denied("OpenCode.jsonc"))
            self.assertTrue(hard_denied(".Cybertron/project.json"))
            self.assertTrue(hard_denied(".Cybertron/Project.json"))
            self.assertTrue(hard_denied(".CYBERTRON/runs/r1/events.jsonl"))
            self.assertTrue(hard_denied("Cybertron/Registry.py"))
            self.assertFalse(hard_denied(".Cybertron/knowledge/index.md"))
            self.assertFalse(hard_denied("src/app.py"))

    def test_scope_guard_git_metadata_follows_the_same_platform_rule(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("real", encoding="utf-8")
            (root / ".GIT").mkdir()
            (root / ".GIT" / "config").write_text("literal", encoding="utf-8")
            guard = ScopeGuard(root, ("**",), allow_vcs_state=True)
            self.assertFalse(guard._allowed(".git/config", is_dir=False))
            self.assertTrue(guard._allowed(".git/HEAD", is_dir=False))
            self.assertTrue(guard._allowed(".GIT/config", is_dir=False))
            self.assertFalse(_is_protected_git_worktree_path(".GIT/worktrees/peer"))
            before = guard.snapshot()
            (root / ".GIT" / "config").write_text("changed", encoding="utf-8")
            (root / ".git" / "config").write_text("tampered", encoding="utf-8")
            report = guard.verify_and_rollback(before)
            self.assertIn(".git/config", report.rejected_paths)
            self.assertNotIn(".GIT/config", report.rejected_paths)
            self.assertEqual((root / ".git" / "config").read_text(encoding="utf-8"), "real")
            self.assertEqual((root / ".GIT" / "config").read_text(encoding="utf-8"), "changed")

            narrow = ScopeGuard(root, ("src/**",), allow_vcs_state=True)
            self.assertFalse(narrow._allowed(".GIT/HEAD", is_dir=False))
            with patch("cybertron.access.fs_is_case_insensitive", return_value=True):
                self.assertTrue(narrow._allowed(".GIT/HEAD", is_dir=False))
                self.assertTrue(narrow._allowed(".git/COMMIT_EDITMSG", is_dir=False))
                self.assertFalse(narrow._allowed(".GIT/config", is_dir=False))
                self.assertTrue(_is_protected_git_worktree_path(".GIT/worktrees/peer"))
                with self.assertRaises(ScopeGuardError):
                    ScopeGuard(root, (".GIT/config",))

    def test_delete_path_hard_denied_parts_fold_case_on_case_insensitive_platforms(self):
        # .cybertron/knowledge is not a hard_denied state path, but delete_path
        # rejects every .cybertron component. Case folding has to happen there.
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(
                '{"governance_mode": "strict"}', encoding="utf-8")
            note = project / ".Cybertron" / "knowledge" / "note.md"
            note.parent.mkdir(parents=True)
            note.write_text("note", encoding="utf-8")
            bridge = V6HostBridge(project)
            node = PlanNode("n1", "task", "doc.write", "alpha-trion", "delete note",
                            write_scope=(str(note),), acceptance=("gone",),
                            verifiers=("scope_guard",))
            plan = bridge.plan(node.to_dict(), "host", objective="delete",
                               access_mode="danger-full-access")
            run_id = plan["run_id"]
            blocked = bridge.delete_path(run_id, "n1", str(note))
            self.assertEqual(blocked["status"], "needs_grant")
            self.assertTrue(note.exists())
            with patch("cybertron.access.fs_is_case_insensitive", return_value=True):
                with self.assertRaisesRegex(HostBridgeError, "hard-denied"):
                    bridge.delete_path(run_id, "n1", str(note))
            self.assertEqual(note.read_text(encoding="utf-8"), "note")


if __name__ == "__main__":
    unittest.main()
