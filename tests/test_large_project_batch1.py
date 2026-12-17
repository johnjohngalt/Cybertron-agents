import json
import tempfile
import unittest
from pathlib import Path

from cybertron.access import hard_denied
from cybertron.gates import diff_facts
from cybertron.graph import GraphRejected, PlanGraph, PlanNode
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.knowledge import read_knowledge_summary
from cybertron.policy import MegatronusCircuitBreaker, PermissionEffect
from cybertron.project_config import ProjectConfigError, effective_write_roots, load_project_config
from cybertron.registry import PRIME_ROLES, THIRTEEN_PRIMES_REGISTRY
from cybertron.scope_guard import FileState, Snapshot


class LargeProjectBatch1Tests(unittest.TestCase):
    def test_solus_alchemist_nexus_have_glob_and_grep_with_sensitive_denies(self):
        by_id = {agent.agent_id: agent for agent in THIRTEEN_PRIMES_REGISTRY}
        for role in ("solus-prime", "alchemist", "nexus-prime"):
            breaker = MegatronusCircuitBreaker(by_id[role].permissions)
            for action in ("glob", "grep"):
                with self.subTest(role=role, action=action):
                    self.assertEqual(breaker.verify_tool_call(action, "*", "ok")[0], PermissionEffect.ALLOW)
                    for secret in (".env", ".ssh/id_rsa", "secrets/key.txt", ".git/config"):
                        self.assertEqual(breaker.verify_tool_call(action, secret, "deny")[0], PermissionEffect.DENY)

    def test_project_config_unlocks_custom_directories_and_blocks_protected_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / ".cybertron").mkdir()
            (project / "packages" / "api").mkdir(parents=True)
            (project / "e2e").mkdir()
            (project / "guides").mkdir()
            (project / "infra").mkdir()
            (project / ".cybertron" / "project.json").write_text(json.dumps({
                "governance_mode": "strict",
                "code_roots": ["packages/api", "services/worker/"],
                "test_roots": ["e2e", "integration"],
                "doc_roots": ["guides"],
                "build_roots": ["infra", "go.mod"],
            }))
            cfg = load_project_config(project)
            self.assertEqual(cfg.code_roots, ("packages/api/**", "services/worker/**"))
            self.assertEqual(cfg.test_roots, ("e2e/**", "integration/**"))
            self.assertEqual(cfg.doc_roots, ("guides/**",))
            self.assertEqual(cfg.build_roots, ("infra/**", "go.mod"))
            self.assertIn("packages/api/**", effective_write_roots(project, "solus-prime", cfg))
            self.assertIn("e2e/**", effective_write_roots(project, "alchemist", cfg))

            bridge = V6HostBridge(project)
            tools = bridge.planning_tools()
            self.assertIn("packages/api/**", tools["write_roots"]["solus-prime"])
            self.assertIn("e2e/**", tools["write_roots"]["alchemist"])

            state = bridge.plan([
                {
                    "node_id": "api-impl", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Implement API handler", "write_scope": ["packages/api/handler.py"],
                    "acceptance": ["handler updated"], "verifiers": ["scope_guard"],
                },
                {
                    "node_id": "e2e-test", "kind": "task", "capability": "test.write", "role": "alchemist",
                    "objective": "Add e2e test", "depends_on": ["api-impl"],
                    "write_scope": ["e2e/test_api.py"],
                    "acceptance": ["e2e added"], "verifiers": ["scope_guard"],
                },
            ], "ses-batch1", objective="Custom roots plan")
            self.assertEqual(state["status"], "ready")

            # Code/test separation still holds across custom roots.
            with self.assertRaises(HostBridgeError):
                bridge.plan({
                    "node_id": "bad-cross", "kind": "task", "capability": "code.write", "role": "solus-prime",
                    "objective": "Write test file", "write_scope": ["e2e/test_api.py"],
                    "acceptance": ["blocked"], "verifiers": ["scope_guard"],
                }, "ses-batch1-bad", objective="Bad cross write")

            with self.assertRaises(GraphRejected):
                PlanGraph([PlanNode(
                    "bad-test", "task", "test.write", "alchemist", "Touch code",
                    write_scope=("packages/api/handler.py",),
                    acceptance=("blocked",), verifiers=("scope_guard",),
                )], extra_write_roots=cfg.extra_write_roots())

    def test_project_config_rejects_protected_or_overlapping_roots(self):
        self.assertTrue(hard_denied(".cybertron/project.json"))
        self.assertTrue(hard_denied(".cybertron/worktrees/run1/n1"))
        self.assertTrue(hard_denied(".cybertron/milestones/m1.json"))
        for bad_payload in (
            {"code_roots": [".git"]},
            {"code_roots": [".opencode"]},
            {"code_roots": [".cybertron/runs"]},
            {"code_roots": [".cybertron/project.json"]},
            {"code_roots": ["cybertron/registry.py"]},
            {"code_roots": ["opencode.jsonc"]},
            {"code_roots": ["tests"]},
            {"test_roots": ["src"]},
            {"code_roots": ["shared"], "test_roots": ["shared"]},
        ):
            with self.subTest(payload=bad_payload), tempfile.TemporaryDirectory() as directory:
                project = Path(directory)
                (project / ".cybertron").mkdir()
                (project / ".cybertron" / "project.json").write_text(json.dumps(bad_payload))
                with self.assertRaises(ProjectConfigError):
                    load_project_config(project)

    def test_diff_facts_groups_custom_code_and_skips_custom_tests(self):
        before = Snapshot({})
        after = Snapshot({
            "packages/api/routes.py": FileState("file", b"def route():\n    return 1\n"),
            "packages/web/page.tsx": FileState("file", b"export const Page = () => null;\n"),
            "e2e/test_flow.py": FileState("file", b"assert True\n"),
        })
        facts = diff_facts(before, after, code_roots=("packages/**",), test_roots=("e2e/**",))
        self.assertEqual(facts.modules, ("packages/api", "packages/web"))

    def test_knowledge_memory_reads_index_safely_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            knowledge = project / ".cybertron" / "knowledge"
            knowledge.mkdir(parents=True)
            (knowledge / "index.md").write_text("# Architecture Index\n- api: handles HTTP\n", encoding="utf-8")
            (knowledge / "decisions.md").write_text("ADR-001: use worktrees\n", encoding="utf-8")
            outside = project / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            (knowledge / "link.md").symlink_to(outside)

            summary = read_knowledge_summary(project)
            self.assertTrue(summary["exists"])
            self.assertEqual(summary["files"], [".cybertron/knowledge/index.md", ".cybertron/knowledge/decisions.md"])
            self.assertIn("Architecture Index", summary["index_excerpt"])

            # alpha-trion can write .cybertron/knowledge/**
            alpha = next(item for item in THIRTEEN_PRIMES_REGISTRY if item.agent_id == "alpha-trion")
            self.assertIn(".cybertron/knowledge/**", PRIME_ROLES["alpha-trion"].write_roots)
            breaker = MegatronusCircuitBreaker(alpha.permissions)
            self.assertEqual(breaker.verify_tool_call("edit", ".cybertron/knowledge/index.md", "k")[0],
                             PermissionEffect.ALLOW)


if __name__ == "__main__":
    unittest.main()
