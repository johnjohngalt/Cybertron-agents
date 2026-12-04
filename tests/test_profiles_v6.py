import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybertron.host_v6 import PlanValidationError, V6HostBridge
from cybertron.profiles import (CheckRejected, detect_profile, has_discoverable_python_tests,
                                run_check)


class ProfilesV6Tests(unittest.TestCase):
    @unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                     "nested sandbox-exec is unsupported; run the host toolchain gate separately")
    def test_real_c_lint_and_build_are_isolated_and_receipted(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.20)\nproject(hello C)\n"
                "add_executable(hello main.c)\n")
            (project / "main.c").write_text(
                '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n')
            for target, binary in (("lint", "clang-tidy"), ("build", "cmake")):
                with self.subTest(target=target):
                    result = run_check(project, target)
                    self.assertEqual(result["status"], "pass", result["receipts"])
                    self.assertIn(binary, result["receipts"][-1]["command"])
                    self.assertTrue(all(item["source"] == "sandbox" and item["exit"] == 0
                                        and item["sha256"] == hashlib.sha256(item["output"].encode()).hexdigest()
                                        for item in result["receipts"]))
            self.assertEqual({path.name for path in project.iterdir()}, {"CMakeLists.txt", "main.c"})

    def test_arbitrary_target_and_symlink_source_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.20)\n")
            with self.assertRaises(CheckRejected):
                run_check(project, "shell")
            (project / "main.c").symlink_to("/etc/passwd")
            with self.assertRaises(CheckRejected):
                run_check(project, "lint")

    def test_arm_project_uses_cross_compile_profile(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.20)\n")
            self.assertEqual(detect_profile(project), "cmake-c")
            (project / "board.ioc").write_text("# board config\n")
            self.assertEqual(detect_profile(project), "cmake-arm")

    @unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                     "nested sandbox-exec is unsupported; run the host toolchain gate separately")
    @unittest.skipUnless(shutil.which("renode"), "Renode is not installed")
    def test_real_renode_sim_receipt_for_heartbeat_fixture(self):
        fixture = Path(__file__).resolve().parent.parent / "stage7_fixture" / "stm32_minimal"
        if not (fixture / "build" / "heartbeat.elf").is_file():
            self.skipTest("heartbeat.elf has not been built")
        result = run_check(fixture, "sim")
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["profile"], "renode")
        receipt = result["receipts"][-1]
        self.assertIn("renode", receipt["command"])
        self.assertEqual(receipt["source"], "sandbox")
        self.assertEqual(receipt["exit"], 0)
        self.assertIn("CYBERTRON_SIM_PASS marker=C7B70001", receipt["output"])
        self.assertEqual(receipt["sha256"], hashlib.sha256(receipt["output"].encode()).hexdigest())
        self.assertEqual({path.name for path in fixture.iterdir()},
                         {"README.md", "app.ld", "build", "heartbeat.s", "sim.resc", "sim.expect"})

    def test_sim_target_requires_script_and_expectation(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m4-test-") as directory:
            project = Path(directory)
            (project / "sim.resc").write_text("echo hello\n")
            with self.assertRaises(CheckRejected):
                run_check(project, "sim")
            (project / "sim.expect").write_text("hello\n")
            self.assertEqual(detect_profile(project), "renode")

    @unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                     "nested sandbox-exec is unsupported; run the host toolchain gate separately")
    def test_zero_test_project_cannot_pass_test_gate(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "pyproject.toml").write_text("[build-system]\nrequires = []\n")
            (project / "tests").mkdir()
            result = run_check(project, "test")
            self.assertEqual(result["status"], "fail")
            self.assertIn("Ran 0 tests", result["receipts"][-1]["output"])

    @unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                     "nested sandbox-exec is unsupported; run the host toolchain gate separately")
    def test_bare_stdlib_python_project_detects_python_and_runs_unittest(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "src").mkdir()
            (project / "tests").mkdir()
            (project / "src" / "text_utils.py").write_text(
                "def normalize_name(text: str) -> str:\n    return ' '.join(text.split())\n"
            )
            (project / "tests" / "test_text_utils.py").write_text(
                "import unittest\nfrom src.text_utils import normalize_name\n"
                "class TextTests(unittest.TestCase):\n"
                "    def test_norm(self):\n"
                "        self.assertEqual(normalize_name('  a   b '), 'a b')\n"
            )
            self.assertEqual(detect_profile(project), "python")
            result = run_check(project, "test")
            self.assertEqual(result["status"], "pass", result["receipts"])
            self.assertIn("Ran 1 test", result["receipts"][-1]["output"])

    def test_discoverable_python_tests_follow_the_unittest_start_directory(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "src").mkdir()
            (project / "src" / "app.py").write_text("VALUE = 1\n")
            self.assertFalse(has_discoverable_python_tests(project))
            (project / "test_app.py").write_text("import unittest\n")
            self.assertTrue(has_discoverable_python_tests(project))
            # An empty tests/ directory is the start dir, so root modules no longer count.
            (project / "tests").mkdir()
            self.assertFalse(has_discoverable_python_tests(project))
            (project / "tests" / "test_app.py").write_text("import unittest\n")
            self.assertTrue(has_discoverable_python_tests(project))
            (project / "tests" / "test_app.py").unlink()
            vendored = project / "tests" / "node_modules"
            vendored.mkdir()
            (vendored / "test_vendor.py").write_text("import unittest\n")
            self.assertFalse(has_discoverable_python_tests(project))

    def test_dsh_test_node_accepts_root_level_unittest_modules(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "src").mkdir()
            (project / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n")
            (project / "test_app.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n"
                "    def test_add(self):\n        self.assertEqual(1, 1)\n"
            )
            nodes = [
                {
                    "node_id": "v-test", "kind": "verify", "capability": "test.write",
                    "role": "alchemist", "objective": "Run unit tests", "write_scope": [],
                    "check_target": "test", "acceptance": ["tests pass"],
                    "verifiers": ["scope_guard"],
                },
                {
                    "node_id": "accept", "kind": "verify", "capability": "accept",
                    "role": "megatronus", "objective": "Accept the test receipt",
                    "depends_on": ["v-test"], "write_scope": [],
                    "acceptance": ["receipt accepted"], "verifiers": ["scope_guard"],
                },
            ]
            available = {
                "test": {"available": True, "profile": "python", "kind": "verify",
                         "capability": "test.write", "role": "alchemist", "receipt": "sandbox"},
            }
            bridge = V6HostBridge(project)
            with patch("cybertron.host_v6.verification_tools", return_value=available):
                state = bridge.plan(nodes, "ses-root-tests", objective="Run tests",
                                    planned_verification=True, host="dsh")
            self.assertEqual(state["status"], "ready")
            self.assertNotIn("check.tests_missing",
                             [item["code"] for item in state["review"]["findings"]])

            (project / "test_app.py").unlink()
            with patch("cybertron.host_v6.verification_tools", return_value=available):
                with self.assertRaises(PlanValidationError) as caught:
                    bridge.plan(nodes, "ses-no-tests", objective="Run tests",
                                planned_verification=True, host="dsh")
            self.assertTrue(any(item["code"] == "check.tests_missing"
                                 for item in caught.exception.findings))

    def test_doc_only_and_ignored_dir_python_files_do_not_detect_python(self):
        with tempfile.TemporaryDirectory(prefix="cybertron-m2-test-") as directory:
            project = Path(directory)
            (project / "README.md").write_text("# Docs only\n")
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "helper.py").write_text("x = 1\n")
            (project / ".venv").mkdir()
            (project / ".venv" / "site.py").write_text("y = 2\n")
            with self.assertRaises(CheckRejected):
                detect_profile(project)


if __name__ == "__main__":
    unittest.main()
