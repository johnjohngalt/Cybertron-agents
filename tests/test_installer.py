import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybertron.installer import apply_install, plan, resolve_payload

ROOT = Path(__file__).resolve().parent.parent


class InstallerCliTest(unittest.TestCase):
    @staticmethod
    def entries():
        # Current macOS sandbox-exec makes Node 26 abort before the CLI starts.
        # CI and the host-side matrix still exercise npm; the isolated QA run
        # checks the Python and Shell paths without weakening its profile.
        return ("python", "shell") if os.environ.get("CYBERTRON_SANDBOX") else ("python", "npm", "shell")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cybertron-installer-"))
        # Isolate the developer's global model profile; installers must match
        # the checked-in bundle, which follows registry defaults.
        self.config_home = self.tmp / "config-home"
        self.config_home.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def env(self):
        return {**os.environ, "XDG_CONFIG_HOME": str(self.config_home)}

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "cybertron.installer", *args],
            cwd=ROOT,
            env=self.env(),
            capture_output=True,
            text=True,
        )

    def run_entry(self, entry, *args):
        commands = {
            "python": [sys.executable, "-m", "cybertron.installer", "init"],
            "npm": ["node", str(ROOT / "bin/cybertron.mjs"), "init"],
            "shell": ["bash", str(ROOT / "install.sh")],
        }
        if entry == "npm" and shutil.which("node") is None:
            self.skipTest("node is unavailable")
        return subprocess.run([*commands[entry], *args, "--project", str(self.tmp)],
                              cwd=ROOT, env=self.env(), capture_output=True, text=True)

    def run_cli_in(self, cwd, *args):
        return subprocess.run(
            [sys.executable, "-m", "cybertron.installer", *args],
            cwd=cwd, env={**self.env(), "PYTHONPATH": str(ROOT)},
            capture_output=True, text=True,
        )

    def test_default_init_is_global(self):
        result = self.run_cli_in(self.tmp, "init", "--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        global_dir = self.config_home / "opencode"
        self.assertEqual(len(list((global_dir / "agents").glob("*.md"))), 13)
        self.assertTrue((global_dir / "plugins" / "shell_policy.mjs").is_file())
        self.assertFalse((self.tmp / ".opencode").exists())

    def test_init_refuses_a_duplicate_install(self):
        project = self.run_cli("init", "--apply", "--project", str(self.tmp))
        self.assertEqual(project.returncode, 0, project.stderr)
        duplicate = self.run_cli_in(self.tmp, "init", "--apply")
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("另一处 Cybertron 安装", duplicate.stderr)
        self.assertFalse((self.config_home / "opencode" / "agents").exists())

    def test_dsh_path_points_at_the_bundled_adapter(self):
        result = self.run_cli("dsh", "path")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = Path(result.stdout.strip())
        self.assertTrue((bundle / "package.json").is_file())
        self.assertEqual(json.loads((bundle / "package.json").read_text())["name"],
                         "@local/cybertron-dsh")
        if shutil.which("node") and not os.environ.get("CYBERTRON_SANDBOX"):
            npm = subprocess.run(["node", str(ROOT / "bin/cybertron.mjs"), "dsh", "path"],
                                 cwd=ROOT, env=self.env(), capture_output=True, text=True)
            self.assertEqual(npm.returncode, 0, npm.stderr)
            self.assertTrue((Path(npm.stdout.strip()) / "cordis.patch.yml").is_file())

    def test_dry_run_does_not_write(self):
        result = self.run_cli("init", "--dry-run", "--project", str(self.tmp))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.tmp / ".opencode").exists())

    def test_apply_installs_thirteen_agents_and_config(self):
        result = self.run_cli("init", "--apply", "--project", str(self.tmp))
        self.assertEqual(result.returncode, 0, result.stderr)
        agents = list((self.tmp / ".opencode" / "agents").glob("*.md"))
        self.assertEqual(len(agents), 13)
        commands = list((self.tmp / ".opencode" / "commands").glob("*.md"))
        self.assertEqual(len(commands), 1)
        self.assertEqual((self.tmp / ".opencode/plugins/hook_logic.mjs").read_bytes(),
                         (ROOT / "cybertron/payload/plugins/hook_logic.mjs").read_bytes())
        self.assertEqual((self.tmp / ".opencode/plugins/shell_policy.mjs").read_bytes(),
                         (ROOT / "cybertron/payload/plugins/shell_policy.mjs").read_bytes())
        config = json.loads(
            (self.tmp / ".opencode" / "opencode.jsonc").read_text()
        )
        self.assertNotIn("default_agent", config)
        self.assertIn("-cybertron.runtime", config["plugins"])

    def test_apply_is_idempotent(self):
        self.run_cli("init", "--apply", "--project", str(self.tmp))
        result = self.run_cli("init", "--apply", "--project", str(self.tmp))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"未变 [1-9][0-9]+")

    def test_doctor_reports_thirteen(self):
        self.run_cli("init", "--apply", "--project", str(self.tmp))
        result = self.run_cli("doctor", "--project", str(self.tmp))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("13", result.stdout)

    def test_three_installers_match_and_keep_numbered_backups(self):
        expected = {(kind, path.name): path.read_bytes()
                    for kind in ("agents", "commands")
                    for path in (ROOT / ".opencode" / kind).glob("*.md")}
        self.assertEqual(len(expected), 14)
        for entry in self.entries():
            with self.subTest(entry=entry):
                project = self.tmp / entry
                project.mkdir()
                original = self.tmp
                self.tmp = project
                try:
                    preview = self.run_entry(entry, "--dry-run")
                    self.assertEqual(preview.returncode, 0, preview.stderr)
                    self.assertFalse((project / ".opencode").exists())
                    installed = self.run_entry(entry, "--apply")
                    self.assertEqual(installed.returncode, 0, installed.stderr)
                    for (kind, name), content in expected.items():
                        self.assertEqual((project / ".opencode" / kind / name).read_bytes(), content)
                    self.assertNotIn("default_agent", json.loads((project / ".opencode/opencode.jsonc").read_text()))
                    self.assertIn("-cybertron.runtime", json.loads((project / ".opencode/opencode.jsonc").read_text())["plugins"])
                    repeated = self.run_entry(entry, "--apply")
                    self.assertEqual(repeated.returncode, 0, repeated.stderr)
                    self.assertRegex(repeated.stdout, r"未变 [1-9][0-9]+")
                    self.assertTrue((project / ".opencode/plugins/cybertron.js").is_file())
                    self.assertTrue((project / ".opencode/plugins/hook_logic.mjs").is_file())
                    self.assertTrue((project / ".opencode/plugins/shell_policy.mjs").is_file())
                    self.assertTrue((project / ".opencode/cybertron-runtime/cybertron/plugin_cli.py").is_file())
                    agent = project / ".opencode/agents/prima.md"
                    agent.write_text("local edit one", encoding="utf-8")
                    self.assertEqual(self.run_entry(entry, "--apply").returncode, 0)
                    self.assertEqual((agent.parent / "prima.md.bak.1").read_text(), "local edit one")
                    agent.write_text("local edit two", encoding="utf-8")
                    self.assertEqual(self.run_entry(entry, "--apply").returncode, 0)
                    self.assertEqual((agent.parent / "prima.md.bak.2").read_text(), "local edit two")
                    self.assertEqual((agent.parent / "prima.md.bak.1").read_text(), "local edit one")
                    doctor_args = ["--doctor"] if entry == "shell" else ["doctor"]
                    if entry == "shell":
                        doctor = subprocess.run(["bash", str(ROOT / "install.sh"), *doctor_args,
                                                 "--project", str(project)], cwd=ROOT,
                                                env=self.env(), capture_output=True, text=True)
                    elif entry == "npm":
                        doctor = subprocess.run(["node", str(ROOT / "bin/cybertron.mjs"),
                                                 *doctor_args, "--project", str(project)], cwd=ROOT,
                                                env=self.env(), capture_output=True, text=True)
                    else:
                        doctor = self.run_cli(*doctor_args, "--project", str(project))
                    self.assertEqual(doctor.returncode, 0, doctor.stderr)
                finally:
                    self.tmp = original

    def test_existing_config_is_preserved_or_rejected_before_install(self):
        for entry in self.entries():
            with self.subTest(entry=entry):
                project = self.tmp / entry
                config_dir = project / ".opencode"
                config_dir.mkdir(parents=True)
                original = self.tmp
                self.tmp = project
                try:
                    raw = '// user comment\n{"default_agent":"build","custom":true}\n'
                    config = config_dir / "opencode.jsonc"
                    config.write_text(raw)
                    self.assertEqual(self.run_entry(entry, "--apply").returncode, 0)
                    self.assertEqual(config.read_text(), raw)
                    shutil.rmtree(config_dir / "agents")
                    shutil.rmtree(config_dir / "commands")
                    config.write_text('{"custom":true}\n')
                    result = self.run_entry(entry, "--apply")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(config.read_text(), '{"custom":true}\n')
                    self.assertEqual(len(list((config_dir / "agents").glob("*.md"))), 13)
                    shutil.rmtree(config_dir / "agents")
                    config.write_text('{broken jsonc\n')
                    rejected = self.run_entry(entry, "--apply")
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertFalse((config_dir / "agents").exists())
                finally:
                    self.tmp = original

    def test_python_install_rolls_back_mid_copy_failure(self):
        good = self.tmp / "good.md"
        good.write_text("good")
        missing = self.tmp / "missing.md"
        target = self.tmp / "installed" / "one.md"
        with self.assertRaises(FileNotFoundError):
            apply_install([("agents", good, target, "new"),
                           ("agents", missing, target.parent / "two.md", "new")])
        self.assertFalse(target.exists())

    def test_node_install_rolls_back_mid_copy_failure(self):
        if shutil.which("node") is None or os.environ.get("CYBERTRON_SANDBOX"):
            self.skipTest("Node installer is verified outside the macOS sandbox")
        code = """
import {applyInstall} from './lib/install.mjs';
import {existsSync, writeFileSync} from 'node:fs';
import path from 'node:path';
const base = process.argv[1];
const good = path.join(base, 'good.md');
writeFileSync(good, 'good');
const target = path.join(base, 'installed', 'one.md');
try {
  applyInstall({items: [
    {src: good, target, state: 'new'},
    {src: path.join(base, 'missing.md'), target: path.join(base, 'installed', 'two.md'), state: 'new'},
  ]});
  process.exit(2);
} catch {
  if (existsSync(target)) process.exit(3);
}
"""
        result = subprocess.run(["node", "--input-type=module", "-e", code, str(self.tmp)],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_shell_install_rolls_back_after_rejecting_symlink(self):
        project = self.tmp / "shell-rollback"
        agents = project / ".opencode/agents"
        agents.mkdir(parents=True)
        original = project / "original.md"
        original.write_text("original")
        (agents / "alpha-trion.md").symlink_to(original)
        result = subprocess.run(["bash", str(ROOT / "install.sh"), "--apply",
                                 "--project", str(project)], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((agents / "alchemist.md").exists())
        self.assertEqual(original.read_text(), "original")

    def test_explicit_ref_overrides_bundled_python_payload(self):
        with patch("cybertron.installer.download_payload", return_value=self.tmp) as download:
            self.assertEqual(resolve_payload("", "v0.1.1", "abc"), self.tmp)
            download.assert_called_once_with("v0.1.1", "abc")

    def test_plan_accepts_repo_opencode_checkout_without_plugins_dir(self):
        target = self.tmp / "repo-plan" / ".opencode"
        items = plan(ROOT / ".opencode", target)
        plugin_targets = {item[2].name for item in items if item[0] == "plugins"}
        self.assertEqual(plugin_targets, {"cybertron.js", "hook_logic.mjs", "shell_policy.mjs"})

    def test_doctor_fails_on_corrupt_config(self):
        self.assertEqual(self.run_cli("init", "--apply", "--project", str(self.tmp)).returncode, 0)
        (self.tmp / ".opencode" / "opencode.jsonc").write_text("{broken jsonc\n", encoding="utf-8")
        py_doc = self.run_cli("doctor", "--project", str(self.tmp))
        self.assertEqual(py_doc.returncode, 1)
        self.assertIn("损坏", py_doc.stdout)
        if shutil.which("node") and not os.environ.get("CYBERTRON_SANDBOX"):
            js_doc = subprocess.run(
                ["node", str(ROOT / "bin/cybertron.mjs"), "doctor", "--project", str(self.tmp)],
                cwd=ROOT, env=self.env(), capture_output=True, text=True,
            )
            self.assertEqual(js_doc.returncode, 1)
            self.assertIn("损坏", js_doc.stdout)

    def test_shell_relative_project_installs_dsh_and_absolute_launcher(self):
        project = self.tmp / "shell-rel"
        project.mkdir()
        installed = subprocess.run(
            ["bash", str(ROOT / "install.sh"), "--apply", "--project", "."],
            cwd=project, env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(installed.returncode, 0, installed.stderr)
        dsh_pkg = project / ".opencode" / "dsh-adapter" / "package.json"
        self.assertTrue(dsh_pkg.is_file())
        launcher = project / ".opencode" / "bin" / "cybertron"
        dsh_out = subprocess.run(
            [str(launcher), "dsh", "path"],
            cwd=self.tmp, env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(dsh_out.returncode, 0, dsh_out.stderr)
        self.assertEqual(Path(dsh_out.stdout.strip()).resolve(), dsh_pkg.parent.resolve())

    def test_cli_project_flag_validation_and_models_help(self):
        py_help = self.run_cli("models", "--help")
        self.assertEqual(py_help.returncode, 0, py_help.stderr)
        self.assertIn("models", py_help.stdout)
        sh_bad = subprocess.run(
            ["bash", str(ROOT / "install.sh"), "--project", "--apply"],
            cwd=ROOT, env=self.env(), capture_output=True, text=True,
        )
        self.assertNotEqual(sh_bad.returncode, 0)
        self.assertFalse((self.tmp / "--apply").exists())
        if shutil.which("node") and not os.environ.get("CYBERTRON_SANDBOX"):
            js_bad = subprocess.run(
                ["node", str(ROOT / "bin/cybertron.mjs"), "init", "--project", "--apply"],
                cwd=ROOT, env=self.env(), capture_output=True, text=True,
            )
            self.assertEqual(js_bad.returncode, 2)
            js_help = subprocess.run(
                ["node", str(ROOT / "bin/cybertron.mjs"), "models", "--help"],
                cwd=ROOT, env=self.env(), capture_output=True, text=True,
            )
            self.assertEqual(js_help.returncode, 0, js_help.stderr)
            self.assertIn("models", js_help.stdout)

    def test_bump_version_check_and_clean_package_guard(self):
        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "bump_version.py"), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import verify_packages
            with self.assertRaises(AssertionError):
                verify_packages._assert_clean_files({"payload/dsh-adapter/__pycache__/x.pyc"}, "test")
            verify_packages._assert_clean_files({"payload/dsh-adapter/index.js"}, "test")
        finally:
            sys.path.pop(0)


if __name__ == "__main__":
    unittest.main()
