import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybertron.access import fs_is_case_insensitive, hard_denied
from cybertron.graph import PlanNode
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.scope_guard import ScopeGuard, ScopeGuardError, _is_protected_git_worktree_path


def _filesystem_preserves_case(root: Path) -> bool:
    probe = root / "AaProbe"
    folded = root / "aaprobe"
    probe.mkdir()
    try:
        folded.mkdir()
    except FileExistsError:
        return False
    return probe.resolve() != folded.resolve()


class ProtectedPathCaseTests(unittest.TestCase):
    def test_platform_default_matches_scheduler_case_folding(self):
        self.assertEqual(fs_is_case_insensitive(), sys.platform in {"darwin", "win32"})

    def test_hard_denied_folds_case_only_when_the_platform_does(self):
        self.assertTrue(hard_denied(".git/config"))
        self.assertTrue(hard_denied(".cybertron/project.json"))
        self.assertTrue(hard_denied("cybertron/registry.py"))
        self.assertFalse(hard_denied("src/app.py"))
        with patch("cybertron.access.fs_is_case_insensitive", return_value=False):
            self.assertFalse(hard_denied(".GIT/config"))
            self.assertFalse(hard_denied(".Cybertron/project.json"))
            self.assertFalse(hard_denied(".Cybertron/runs/r1"))
            self.assertFalse(hard_denied("Cybertron/Registry.py"))
            self.assertTrue(hard_denied(".git/config"))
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
            narrow = ScopeGuard(root, ("src/**",), allow_vcs_state=True)
            broad = ScopeGuard(root, ("**",), allow_vcs_state=True)
            with patch("cybertron.access.fs_is_case_insensitive", return_value=False):
                self.assertTrue(narrow._allowed(".git/HEAD", is_dir=False))
                self.assertFalse(narrow._allowed(".GIT/HEAD", is_dir=False))
                self.assertFalse(broad._allowed(".git/config", is_dir=False))
                self.assertTrue(broad._allowed(".GIT/config", is_dir=False))
                self.assertFalse(_is_protected_git_worktree_path(".GIT/worktrees/peer"))
                ScopeGuard(root, (".GIT/config",))
            with patch("cybertron.access.fs_is_case_insensitive", return_value=True):
                self.assertTrue(narrow._allowed(".GIT/HEAD", is_dir=False))
                self.assertTrue(narrow._allowed(".git/COMMIT_EDITMSG", is_dir=False))
                self.assertFalse(broad._allowed(".GIT/config", is_dir=False))
                self.assertTrue(_is_protected_git_worktree_path(".GIT/worktrees/peer"))
                with self.assertRaises(ScopeGuardError):
                    ScopeGuard(root, (".GIT/config",))

            if not _filesystem_preserves_case(root):
                return
            literal = root / ".GIT"
            literal.mkdir()
            (literal / "config").write_text("literal", encoding="utf-8")
            broad = ScopeGuard(root, ("**",), allow_vcs_state=True)
            with patch("cybertron.access.fs_is_case_insensitive", return_value=False):
                before = broad.snapshot()
                (literal / "config").write_text("changed", encoding="utf-8")
                (root / ".git" / "config").write_text("tampered", encoding="utf-8")
                report = broad.verify_and_rollback(before)
            self.assertIn(".git/config", report.rejected_paths)
            self.assertNotIn(".GIT/config", report.rejected_paths)
            self.assertEqual((root / ".git" / "config").read_text(encoding="utf-8"), "real")
            self.assertEqual((literal / "config").read_text(encoding="utf-8"), "changed")

    def test_delete_path_hard_denied_parts_fold_case_only_when_the_platform_does(self):
        # .cybertron/knowledge is not a hard_denied state path, but delete_path
        # rejects every .cybertron component. The directory is not created, so
        # resolve() keeps the requested spelling on a case-insensitive volume.
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            note = project / ".Cybertron" / "knowledge" / "note.md"
            bridge = V6HostBridge(project)
            node = PlanNode("n1", "task", "doc.write", "alpha-trion", "delete note",
                            write_scope=(str(note),), acceptance=("gone",),
                            verifiers=("scope_guard",))
            with patch("cybertron.access.fs_is_case_insensitive", return_value=False):
                plan = bridge.plan(node.to_dict(), "host", objective="delete",
                                   access_mode="danger-full-access")
                blocked = bridge.delete_path(plan["run_id"], "n1", str(note))
            self.assertEqual(blocked["status"], "absent")
            with patch("cybertron.access.fs_is_case_insensitive", return_value=True):
                with self.assertRaisesRegex(HostBridgeError, "hard-denied"):
                    bridge.delete_path(plan["run_id"], "n1", str(note))


if __name__ == "__main__":
    unittest.main()
