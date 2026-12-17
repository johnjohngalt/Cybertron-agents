import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from cybertron.graph import PlanNode
from cybertron.host_v6 import V6HostBridge
from cybertron.v6_cli import main


class V6CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.project = Path(self.temp.name)
        bridge = V6HostBridge(self.project)
        plan = bridge.plan(
            PlanNode("n1", "task", "doc.write", "alpha-trion", "write docs",
                     write_scope=("README.md",), acceptance=("docs",),
                     verifiers=("scope_guard",), satisfies=("d1",)).to_dict(),
            "host-session", objective="write docs",
            intent={"goal": "write docs", "confirmed": True,
                    "done": [{"id": "d1", "criterion": "docs", "evidence": "artifact"}]})
        self.run_id = plan["run_id"]
        self.slug = plan["slug"]

    def tearDown(self):
        self.temp.cleanup()

    def output(self, argv, *, append_project=True):
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        full_argv = argv + ["--project", str(self.project)] if append_project else argv
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            code = main(full_argv)
        return code, stdout_buf.getvalue(), stderr_buf.getvalue()

    def test_runs_and_show(self):
        discovered = V6HostBridge(self.project).list_runs()["runs"]
        self.assertEqual(discovered[0]["run_id"], self.run_id)
        self.assertEqual(discovered[0]["status"], "ready")
        self.assertTrue(discovered[0]["next_actions"])
        code, text, err = self.output(["runs"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn(self.slug, text)
        self.assertIn("0/1", text)

        code, text, err = self.output(["show", self.run_id])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("governance_mode:", text)
        self.assertIn("coverage: 0/1", text)
        self.assertIn("d1", text)

    def test_grants_and_lineage(self):
        bridge = V6HostBridge(self.project)
        request = bridge.grant_request(self.run_id, "n1", "write.expand")
        bridge.grant_approve(self.run_id, request["request_id"])
        code, text, err = self.output(["grants", self.run_id])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("write.expand", text)

        code, text, err = self.output(["lineage", self.run_id])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn(self.slug, text)

    def test_project_cwd_env_and_symlink_resolution(self):
        with tempfile.TemporaryDirectory() as other_cwd, tempfile.TemporaryDirectory() as link_parent:
            symlink_project = Path(link_parent) / "project-link"
            symlink_project.symlink_to(self.project)
            previous_cwd = os.getcwd()
            try:
                os.chdir(other_cwd)
                with mock.patch.dict(os.environ, {"CYBERTRON_PROJECT_CWD": str(symlink_project)}):
                    for argv in (["runs"], ["runs", "--project", "."], ["show", self.run_id]):
                        code, out, err = self.output(argv, append_project=False)
                        self.assertEqual(code, 0)
                        self.assertEqual(err, "")
                        self.assertIn(self.slug, out)
            finally:
                os.chdir(previous_cwd)

    def test_top_level_project_flag_before_subcommand(self):
        code, out, err = self.output(["--project", str(self.project), "runs"], append_project=False)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn(self.run_id[:8], out)
        self.assertIn(self.slug, out)

    def test_corrupt_run_emits_warning_while_keeping_valid_runs(self):
        bad_json_dir = self.project / ".cybertron" / "runs" / "bad-json-dir"
        bad_json_dir.mkdir(parents=True)
        (bad_json_dir / "run.json").write_text("{not-json", encoding="utf-8")

        broken_ledger_dir = self.project / ".cybertron" / "runs" / "00000000-0000-0000-0000-000000000000"
        broken_ledger_dir.mkdir(parents=True)
        (broken_ledger_dir / "run.json").write_text(
            '{"run_id": "00000000-0000-0000-0000-000000000000", "slug": "broken"}',
            encoding="utf-8",
        )

        code, out, err = self.output(["runs"])
        self.assertEqual(code, 0)
        self.assertIn(self.run_id[:8], out)
        self.assertIn("警告:", err)
        self.assertIn("bad-json-dir", err)
        self.assertIn("00000000-0000-0000-0000-000000000000", err)

        show_code, show_out, show_err = self.output(["show", self.run_id])
        self.assertEqual(show_code, 0)
        self.assertEqual(show_err, "")
        self.assertIn(self.run_id, show_out)

    def test_symlinked_storage_returns_exit_code_2(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as target:
            project = Path(outer) / "proj"
            project.mkdir()
            (project / ".cybertron").symlink_to(target)
            code, out, err = self.output(["runs", "--project", str(project)], append_project=False)
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("错误:", err)

    def test_short_prefix_and_slug_resolve_show_grants_and_lineage(self):
        short_id = self.run_id[:8]
        for argv in (["show", short_id], ["grants", short_id], ["lineage", short_id]):
            code, out, err = self.output(argv)
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
        code, out, err = self.output(["show", self.slug])
        self.assertEqual(code, 0, err)
        self.assertIn(self.run_id, out)


if __name__ == "__main__":
    unittest.main()
