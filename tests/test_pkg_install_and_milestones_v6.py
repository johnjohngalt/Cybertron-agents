import tempfile
import unittest
from pathlib import Path

from cybertron.graph import PlanGraph, PlanNode
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.milestones import MilestoneError, create_milestone
from cybertron.policy import MegatronusCircuitBreaker, PermissionEffect
from cybertron.registry import PRIME_ROLES, THIRTEEN_PRIMES_REGISTRY
from cybertron.toolgate import infer


def _role(agent_id):
    return next(item for item in THIRTEEN_PRIMES_REGISTRY if item.agent_id == agent_id)


class PkgInstallTests(unittest.TestCase):
    def test_nexus_can_edit_manifests_and_install_commands_ask(self):
        breaker = MegatronusCircuitBreaker(_role("nexus-prime").permissions)
        for manifest in ("pyproject.toml", "requirements-dev.txt", "package.json", "pnpm-lock.yaml",
                         "yarn.lock", "Cargo.toml", "Cargo.lock", "go.mod", "go.sum"):
            with self.subTest(manifest=manifest):
                self.assertEqual(breaker.verify_tool_call("edit", manifest, f"m-{manifest}")[0], PermissionEffect.ALLOW)
        for command in ("npm install lodash", "pnpm add zod", "pip install requests",
                        "cargo add serde", "go get example.com/x", "go mod tidy"):
            with self.subTest(command=command):
                self.assertEqual(breaker.verify_tool_call("shell", command, f"c-{command}")[0], PermissionEffect.ASK)
        # Other roles still cannot touch manifests.
        solus = MegatronusCircuitBreaker(_role("solus-prime").permissions)
        self.assertEqual(solus.verify_tool_call("edit", "package.json", "m")[0], PermissionEffect.DENY)
        quintus = MegatronusCircuitBreaker(_role("quintus-prime").permissions)
        self.assertEqual(quintus.verify_tool_call("edit", "pyproject.toml", "m")[0], PermissionEffect.DENY)

    def test_toolgate_infers_pkg_install_for_all_ecosystems(self):
        for command in ("npm ci", "pnpm install", "yarn add react", "uv sync", "uv add httpx",
                        "pip3 install x", "cargo fetch", "go get a/b", "go mod tidy"):
            with self.subTest(command=command):
                self.assertIn("pkg.install", infer("shell", {"command": command}, Path(".")))
        self.assertEqual(infer("shell", {"command": "npm test"}, Path(".")), [])

    def test_gate_tool_requires_human_pkg_install_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / ".cybertron").mkdir(parents=True, exist_ok=True)
            (project / ".cybertron" / "project.json").write_text('{"governance_mode": "strict"}', encoding="utf-8")
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "deps", "kind": "task", "capability": "build.config", "role": "nexus-prime",
                "objective": "Add dependency", "write_scope": ["package.json"],
                "acceptance": ["dependency declared"], "verifiers": ["scope_guard"],
            }, "ses-pkg", objective="Add a dependency")
            findings = state["review"]["findings"]
            self.assertTrue(any(f["code"] == "grant.pkg_install_advised" for f in findings))
            gate = bridge.gate_tool(state["run_id"], "deps", "shell", {"command": "npm install zod"})
            self.assertEqual(gate["action"], "needs_grant")
            self.assertEqual(gate["kinds"], ["pkg.install"])
            request = bridge.grant_request(state["run_id"], "deps", "pkg.install", reason="add zod")
            bridge.grant_approve(state["run_id"], request["request_id"], via="test")
            allowed = bridge.gate_tool(state["run_id"], "deps", "shell", {"command": "npm install zod"})
            self.assertEqual(allowed["action"], "allow")
            # once-mode grant is consumed.
            again = bridge.gate_tool(state["run_id"], "deps", "shell", {"command": "npm install zod"})
            self.assertEqual(again["action"], "needs_grant")

    def test_python_module_pip_install_needs_a_scoped_pkg_grant(self):
        command = "python3 -m pip install requests"
        self.assertEqual(infer("shell", {"command": command}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python -m pip list"}, Path(".")), [])
        scope = V6HostBridge._gate_scope("pkg.install", "shell", {"command": command}, Path("."))
        self.assertEqual(scope["package"], "requests")
        prefixed = V6HostBridge._gate_scope(
            "pkg.install", "shell", {"command": "python -X utf8 -m pip install requests"}, Path("."))
        self.assertEqual(prefixed["package"], "requests")
        self.assertEqual(
            V6HostBridge._gate_scope("pkg.install", "shell", {"command": "pip install requests"}, Path("."))["package"],
            "requests")
        self.assertEqual(
            V6HostBridge._gate_scope("pkg.install", "shell", {"command": "npm install zod"}, Path("."))["package"],
            "zod")
        self.assertEqual(
            V6HostBridge._gate_scope("pkg.install", "shell", {"command": "go get example.com/x"}, Path("."))["package"],
            "example.com/x")
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / ".cybertron").mkdir(parents=True, exist_ok=True)
            (project / ".cybertron" / "project.json").write_text(
                '{"governance_mode": "strict"}', encoding="utf-8")
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "deps", "kind": "task", "capability": "build.config", "role": "nexus-prime",
                "objective": "Install requests", "write_scope": ["requirements.txt"],
                "acceptance": ["dependency declared"], "verifiers": ["scope_guard"],
            }, "ses-py-pip", objective="Install requests")
            blocked = bridge.gate_tool(state["run_id"], "deps", "shell", {"command": command})
            self.assertEqual(blocked["action"], "needs_grant")
            self.assertEqual(blocked["kinds"], ["pkg.install"])
            listed = bridge.gate_tool(state["run_id"], "deps", "shell", {"command": "python3 -m pip list"})
            self.assertEqual(listed["action"], "allow")
            request = bridge.grant_request(
                state["run_id"], "deps", "pkg.install", scope={"package": "requests"}, mode="once")
            bridge.grant_approve(state["run_id"], request["request_id"])
            allowed = bridge.gate_tool(state["run_id"], "deps", "shell", {"command": command})
            self.assertEqual(allowed["action"], "allow")
            other = bridge.gate_tool(
                state["run_id"], "deps", "shell", {"command": "python3 -m pip install flask"})
            self.assertEqual(other["action"], "needs_grant")


class MilestoneTests(unittest.TestCase):
    def test_vector_checkpoint_capability_is_registered(self):
        self.assertIn("vcs.checkpoint", PRIME_ROLES["vector-prime"].capabilities)
        PlanGraph([PlanNode("cp", "task", "vcs.checkpoint", "vector-prime", "checkpoint",
                            requires=("vcs.write",), acceptance=("tag recorded",),
                            verifiers=("scope_guard",))])
        for role in ("prima", "thirteenth"):
            self.assertEqual(MegatronusCircuitBreaker(_role(role).permissions)
                             .verify_tool_call("cy_milestone", "*", "m")[0], PermissionEffect.ALLOW)
        self.assertEqual(MegatronusCircuitBreaker(_role("solus-prime").permissions)
                         .verify_tool_call("cy_milestone", "*", "m")[0], PermissionEffect.DENY)

    def test_invalid_milestone_definitions_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            with self.assertRaises(MilestoneError):
                create_milestone(project, "Bad ID", "t", [{"stage_id": "s1", "title": "x"}])
            with self.assertRaises(MilestoneError):
                create_milestone(project, "m1", "t", [{"stage_id": "s1", "title": "x", "depends_on": ["s9"]}])

    def test_milestone_lifecycle_surfaces_checkpoint_after_run_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / ".cybertron").mkdir(parents=True, exist_ok=True)
            (project / ".cybertron" / "project.json").write_text('{"governance_mode": "strict"}', encoding="utf-8")
            bridge = V6HostBridge(project)
            ms = bridge.milestone("create", milestone_id="v1", title="Release v1", stages=[
                {"stage_id": "docs", "title": "Docs stage"},
                {"stage_id": "api", "title": "API stage", "depends_on": ["docs"]},
            ])
            self.assertEqual(ms["status"], "active")
            self.assertTrue((project / ".cybertron" / "milestones" / "v1.json").is_file())
            state = bridge.plan({
                "node_id": "n1", "kind": "task", "capability": "doc.write", "role": "alpha-trion",
                "objective": "Write notes", "write_scope": ["notes.md"],
                "acceptance": ["notes exist"], "verifiers": ["scope_guard"],
            }, "ses-ms", objective="Docs stage")
            bridge.milestone("attach_run", milestone_id="v1", stage_id="docs", run_id=state["run_id"])
            with self.assertRaises(HostBridgeError):
                bridge.milestone("prepare_checkpoint", milestone_id="v1", stage_id="docs")

            started = bridge.before(state["run_id"], "n1", "alpha-trion", state["card"], "call-ms")
            bridge.after(state["run_id"], "call-ms", started["token"], "child-ms", "completed", 3)
            (project / "notes.md").write_text("done\n", encoding="utf-8")
            done = bridge.finish(state["run_id"], started["token"], "child-ms", call_id="call-ms")
            self.assertEqual(done["status"], "completed")
            self.assertEqual(done["milestone_checkpoint"]["stage_id"], "docs")
            events = (Path(done["events_path"])).read_text()
            self.assertIn("milestone.stage_completed", events)

            prepared = bridge.milestone("prepare_checkpoint", milestone_id="v1")
            spec = prepared["checkpoint"]["node_spec"]
            self.assertEqual(spec["role"], "vector-prime")
            self.assertEqual(spec["capability"], "vcs.checkpoint")
            self.assertEqual(spec["requires"], ["vcs.write"])
            cp_state = bridge.plan(spec, "ses-cp", objective="Checkpoint docs")
            self.assertEqual(cp_state["status"], "ready")
            blocked = bridge.before(cp_state["run_id"], spec["node_id"], "vector-prime",
                                    cp_state["card"], "call-cp")
            self.assertEqual(blocked["needs_grant"], ["vcs.write"])

            recorded = bridge.milestone("record_checkpoint", milestone_id="v1", stage_id="docs",
                                        status="created", commit_sha="abc123", tag="ms-v1-docs")
            docs = next(item for item in recorded["stages"] if item["stage_id"] == "docs")
            self.assertEqual(docs["checkpoint"]["status"], "created")
            self.assertEqual(recorded["status"], "active")
            listed = bridge.milestone("list")
            self.assertEqual([item["milestone_id"] for item in listed["milestones"]], ["v1"])


if __name__ == "__main__":
    unittest.main()
