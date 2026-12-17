import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from cybertron.fenced_shell import allowed_commands
from cybertron.host_v6 import V6HostBridge
from cybertron.profiles import available_check_targets, detect_profile, run_check, verification_tools
from cybertron.project_config import ProjectConfigError, load_project_config


class CustomChecksAndProfilesTests(unittest.TestCase):
    def test_expanded_fenced_shell_commands_and_language_profiles(self):
        self.assertEqual(allowed_commands("alchemist", [["go", "test", "./..."]]), [["go", "test", "./..."]])
        self.assertEqual(allowed_commands("alchemist", [["npm", "test"]]), [["npm", "test"]])
        self.assertEqual(allowed_commands("alchemist", [["pnpm", "test"]]), [["pnpm", "test"]])
        self.assertEqual(allowed_commands("alchemist", [["cargo", "check"]]), [["cargo", "check"]])
        self.assertEqual(allowed_commands("micronus-prime", [["tsc", "--noEmit"]]), [["tsc", "--noEmit"]])

        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
            self.assertEqual(detect_profile(project), "go")
            (project / "go.mod").unlink()
            (project / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n')
            self.assertEqual(detect_profile(project), "rust")

    def test_project_custom_checks_validation_rejects_disallowed_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "checks": {
                    "bad-shell": {"argv": ["bash", "-c", "rm -rf /"], "role": "alchemist"},
                },
            }))
            with self.assertRaises(ProjectConfigError):
                load_project_config(project)

            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "checks": {
                    "bad-flag": {"argv": ["pytest", "--eval=1"], "role": "alchemist"},
                },
            }))
            with self.assertRaises(ProjectConfigError):
                load_project_config(project)

    @unittest.skipIf(os.environ.get("CYBERTRON_SANDBOX") == "1",
                     "nested sandbox-exec is unsupported")
    def test_custom_named_check_targets_and_ignore_dirs_execute_in_sandbox(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / ".cybertron").mkdir()
            (project / "api_tests").mkdir()
            (project / "api_tests" / "test_api.py").write_text(
                "import unittest\nclass Api(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            (project / "huge_cache").mkdir()
            (project / "huge_cache" / "broken.py").write_text("this is not copied", encoding="utf-8")
            (project / ".next").mkdir()
            (project / ".next" / "bundle.js").write_text("ignored", encoding="utf-8")
            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "governance_mode": "strict",
                "ignore_dirs": ["huge_cache"],
                "checks": {
                    "test:api": {
                        "argv": ["python3", "-m", "unittest", "discover", "-s", "api_tests"],
                        "role": "alchemist",
                    },
                },
            }))
            targets = available_check_targets(project)
            self.assertIn("test:api", targets)
            tools = verification_tools(project)
            self.assertTrue(tools["test:api"]["available"], tools["test:api"])
            result = run_check(project, "test:api")
            self.assertEqual(result["status"], "pass", result["receipts"])
            self.assertEqual(result["target"], "test:api")

            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "v-api", "kind": "verify", "capability": "test.write", "role": "alchemist",
                "objective": "Run test:api", "write_scope": [], "check_target": "test:api",
                "acceptance": ["api tests pass"], "verifiers": ["scope_guard"],
            }, "ses-custom-check", objective="Run custom API check", planned_verification=True)
            self.assertEqual(state["status"], "ready")


if __name__ == "__main__":
    unittest.main()
