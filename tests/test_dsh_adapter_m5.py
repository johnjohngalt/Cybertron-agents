import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUNDLE = ROOT / "cybertron" / "dsh_adapter"

EXPECTED_TOOLS = (
    "cy_plan",
    "cy_state",
    "cy_runs",
    "cy_resume",
    "cy_new_run",
    "cy_cancel",
    "cy_capabilities",
    "cy_ask",
    "cy_escalate",
    "cy_check",
    "cy_shell",
    "cy_verify",
    "cy_review_reject",
    "cy_delete",
    "cy_templates",
    "cy_metrics",
    "cy_worktree_merge",
    "cy_milestone",
)


class DshAdapterBundleTests(unittest.TestCase):
    def test_manifest_and_display_resources_are_loadable(self):
        manifest = json.loads((BUNDLE / "package.json").read_text())
        self.assertEqual(manifest["name"], "@local/cybertron-dsh")
        self.assertEqual(manifest["type"], "module")
        self.assertEqual(manifest["dsh"]["bundle"]["patch"], "./cordis.patch.yml")
        self.assertIn("./icon", manifest["exports"])
        self.assertIn("./locale/*.json", manifest["exports"])
        for name in ("index.js", "bridge.js", "roles_manifest.mjs", "cordis.patch.yml", "docs"):
            self.assertIn(name, manifest["files"])
        for locale in ("en", "zh"):
            meta = json.loads((BUNDLE / "locale" / f"{locale}.json").read_text())["meta"]
            self.assertEqual(meta["title"], "Cybertron")
            self.assertTrue(meta["description"])
            self.assertTrue((BUNDLE / meta["detail"]).is_file())
        self.assertIn("<svg", (BUNDLE / "icon.svg").read_text())

    def test_patch_adds_only_a_preset_and_mounts_the_bundle_inside_it(self):
        patch = (BUNDLE / "cordis.patch.yml").read_text()
        self.assertIn("id: preset-cybertron", patch)
        self.assertIn("name: '@deepseek-ai/dsh-agent-preset'", patch)
        self.assertIn("id: cybertron-dsh", patch)
        self.assertIn("name: '@local/cybertron-dsh'", patch)
        self.assertIn("provider: spawn", patch)
        self.assertIn("name: Cybertron", patch)
        self.assertNotIn("Cybertron v6", patch)
        # Prompt aligns with structured natural language reporting, knowledge index, worktrees, pkg.install, and milestones.
        for marker in ("⏳", "📋", "🔄", "⏸️", ".cybertron/knowledge/index.md", "cy_worktree_merge", "cy_milestone"):
            self.assertIn(marker, patch)
        # The cy_* plugin is mounted under the preset, not as a host row.
        host_rows = [line for line in patch.splitlines()
                     if line.strip().startswith("- id:") and "preset-cybertron" not in line
                     and "cybertron-dsh" not in line and not line.startswith("          ")]
        self.assertEqual(host_rows, [])
        self.assertIn("python: python3", patch)
        for plugin_name in ("@deepseek-ai/dsh-tool-fs", "@deepseek-ai/dsh-tool-fs-search",
                            "@deepseek-ai/dsh-tool-bash", "@deepseek-ai/dsh-tool-pwsh"):
            self.assertIn(plugin_name, patch)

    def test_preset_isolates_the_compaction_service_provider(self):
        # A preset-mounted service provider must live in a cordis:group
        # isolation realm; otherwise DSH's activation audit reports the preset
        # as broken instead of composing it.
        patch = (BUNDLE / "cordis.patch.yml").read_text()
        self.assertIn("name: cordis:group", patch)
        self.assertIn("isolate:", patch)
        self.assertIn("compaction: true", patch)
        # compaction-basic must be nested under the group, never a direct child
        # of `plugins`.
        direct = [
            line for line in patch.splitlines()
            if line.strip() == "- id: compaction-basic"
        ]
        self.assertEqual(len(direct), 1)
        # Direct preset children indent by 10 spaces; group children by 14.
        self.assertTrue(direct[0].startswith("              - id: compaction-basic"))

    def test_plugin_uses_the_transport_bridge_and_registers_all_seventeen_tools(self):
        source = (BUNDLE / "index.js").read_text()
        bridge_source = (BUNDLE / "bridge.js").read_text()
        self.assertIn("from './bridge.js'", source)
        self.assertNotIn("@deepseek-ai/dsh-", source)
        self.assertNotIn("@deepseek-ai/dsh-", bridge_source)
        self.assertIn("compileParameters(", source)
        for tool in EXPECTED_TOOLS:
            self.assertIn(f"name: '{tool}'", source)
        for hook_ref in ("ctx.tools?.guard", "'tools/pre-execute'", "'subagent/start'", "'subagent/end'", "'tools/result'"):
            self.assertIn(hook_ref, source)
        self.assertIn("spawn(", bridge_source)

    def test_detail_doc_lists_all_tools_hooks_and_host_boundaries(self):
        detail = (BUNDLE / "docs" / "DETAIL.md").read_text()
        for tool in EXPECTED_TOOLS:
            self.assertIn(f"`{tool}`", detail)
        self.assertIn("ctx.tools.guard", detail)
        self.assertIn("ctx.approval.request", detail)
        self.assertIn("OpenCode V2", detail)


if __name__ == "__main__":
    unittest.main()
