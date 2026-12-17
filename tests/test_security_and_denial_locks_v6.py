import hashlib
import tempfile
import unittest
from pathlib import Path

from cybertron.graph import PlanNode
from cybertron.grants import covers
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.policy import MegatronusCircuitBreaker, PermissionEffect
from cybertron.registry import THIRTEEN_PRIMES_REGISTRY
from cybertron.toolgate import infer


def _role(agent_id: str):
    return next(item for item in THIRTEEN_PRIMES_REGISTRY if item.agent_id == agent_id)


class SecurityAndDenialLockTests(unittest.TestCase):
    def test_grant_denied_blocks_node_siblings_and_before(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            bridge = V6HostBridge(project)
            state = bridge.plan([
                {
                    "node_id": "n1", "kind": "task", "capability": "doc.write",
                    "role": "alpha-trion", "objective": "Install and write",
                    "write_scope": ["notes.md"], "requires": ["pkg.install"],
                    "acceptance": ["ok"], "verifiers": ["scope_guard"],
                },
                {
                    "node_id": "n2", "kind": "task", "capability": "code.write",
                    "role": "solus-prime", "objective": "Edit sibling file",
                    "write_scope": ["src/app.py"],
                    "acceptance": ["ok"], "verifiers": ["scope_guard"],
                },
            ], "ses-deny", host="dsh")
            run_id = state["run_id"]
            req = bridge.grant_request(run_id, "n1", "write.expand", reason="need expand")
            denied = bridge.grant_deny(run_id, req["request_id"], "human rejected")
            self.assertEqual(denied["node_id"], "n1")
            self.assertEqual(denied["kind"], "write.expand")

            after_deny = bridge.state(run_id)
            self.assertIn("n1", after_deny["denied_nodes"])
            self.assertEqual(after_deny["ready_nodes"], [])
            self.assertEqual(after_deny["status"], "blocked")
            self.assertEqual(after_deny["next_actions"][0]["denied_nodes"]["n1"]["kind"], "write.expand")

            with self.assertRaisesRegex(HostBridgeError, "grant was denied by human"):
                bridge.before(run_id, "n1", "alpha-trion", state["nodes"][0]["card"], "call-1")
            with self.assertRaisesRegex(HostBridgeError, "node is not ready"):
                bridge.before(run_id, "n2", "solus-prime", state["nodes"][1]["card"], "call-2")

    def test_awaiting_approval_locks_until_ask_approved(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            target = project / "notes.md"
            content = b"already here\n"
            target.write_bytes(content)
            sha = hashlib.sha256(content).hexdigest()
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "n1", "kind": "task", "capability": "doc.write",
                "role": "alpha-trion", "objective": "Update notes",
                "write_scope": ["notes.md"],
                "expected_content_sha256": sha,
            }, "ses-approval", require_approval=True)
            run_id = state["run_id"]
            self.assertEqual(state["status"], "awaiting_approval")
            self.assertTrue(state["awaiting_approval"])
            self.assertEqual(state["ready_nodes"], [])
            self.assertEqual(state["next_actions"][0]["tool"], "cy_ask")

            with self.assertRaisesRegex(HostBridgeError, "awaiting human approval"):
                bridge.before(run_id, "n1", "alpha-trion", state["nodes"][0]["card"], "call-1")

            unlocked = bridge.ask(run_id, "Approve plan execution?", approved=True)
            self.assertFalse(unlocked["awaiting_approval"])
            self.assertEqual(unlocked["status"], "ready")
            self.assertEqual(unlocked["ready_nodes"], ["n1"])

    def test_cancel_run_stops_active_and_ready_dispatches(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            bridge = V6HostBridge(project)
            state = bridge.plan([
                {"node_id": "n1", "capability": "code.write", "role": "solus-prime",
                 "objective": "Task 1", "write_scope": ["src/a.py"]},
                {"node_id": "n2", "capability": "code.write", "role": "solus-prime",
                 "objective": "Task 2", "depends_on": ["n1"], "write_scope": ["src/b.py"]},
            ], "ses-cancel")
            run_id = state["run_id"]
            started = bridge.before(run_id, "n1", "solus-prime", state["nodes"][0]["card"], "call-1")
            self.assertEqual(started["status"], "running")

            cancelled = bridge.cancel_run(run_id, reason="User clicked cancel")
            self.assertEqual(cancelled["status"], "cancelled")
            self.assertTrue(cancelled["cancelled"])
            self.assertEqual(cancelled["ready_nodes"], [])
            self.assertEqual(cancelled["next_actions"], [])
            self.assertEqual(cancelled["active_dispatches"], [])

            with self.assertRaisesRegex(HostBridgeError, "cancelled"):
                bridge.before(run_id, "n2", "solus-prime", state["nodes"][1]["card"], "call-2")

    def test_scoped_grants_do_not_bypass_unscoped_or_cross_action_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            (project / "src").mkdir()
            victim = project / "src" / "victim.txt"
            victim.write_text("keep me", encoding="utf-8")
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "n1", "capability": "code.write", "role": "solus-prime",
                "objective": "Full access task", "write_scope": ["src/victim.txt"],
            }, "ses-scope", access_mode="danger-full-access")
            run_id = state["run_id"]
            danger_a = bridge.intercept(run_id, "bash", {"command": "rm -rf /tmp/a"})
            req = bridge.grant_request(
                run_id, "*", "dangerous.confirm",
                scope={"command_sha256": danger_a["command_sha256"]},
                mode="once",
            )
            grant = bridge.grant_approve(run_id, req["request_id"])

            self.assertFalse(covers(grant, "n1", "dangerous.confirm", {}))
            self.assertEqual(bridge.delete_path(run_id, "n1", str(victim))["status"], "deleted"
                             if bridge._project_config().allow_project_delete_without_grant else "needs_grant")

            (project / ".cybertron").mkdir(parents=True, exist_ok=True)
            (project / ".cybertron" / "project.json").write_text('{"governance_mode": "strict"}', encoding="utf-8")
            victim.write_text("keep strict", encoding="utf-8")
            self.assertEqual(bridge.delete_path(run_id, "n1", str(victim))["status"], "needs_grant")
            self.assertTrue(victim.exists())
            danger_b = bridge.intercept(run_id, "bash", {"command": "rm -rf /tmp/b"}, node_id="n1")
            self.assertEqual(danger_b["action"], "confirm")

    def test_standing_grants_blocked_for_irreversible_or_strict_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            bridge = V6HostBridge(project)
            state = bridge.plan({
                "node_id": "n1", "capability": "code.write", "role": "solus-prime",
                "objective": "Write", "write_scope": ["src/a.py"],
            }, "ses-strict-mode")
            run_id = state["run_id"]
            with self.assertRaisesRegex(HostBridgeError, "standing"):
                bridge.grant_request(run_id, "n1", "dangerous.confirm", mode="standing")
            (project / ".cybertron").mkdir(parents=True, exist_ok=True)
            (project / ".cybertron" / "project.json").write_text('{"governance_mode": "strict"}', encoding="utf-8")
            with self.assertRaisesRegex(HostBridgeError, "standing"):
                bridge.grant_request(run_id, "n1", "pkg.install", mode="standing")
            with self.assertRaisesRegex(HostBridgeError, "once"):
                bridge.grant_request(run_id, "n1", "vcs.push", mode="run")

    def test_toolgate_catches_bypasses_and_ignores_quoted_search_literals(self):
        self.assertEqual(infer("shell", {"command": "git -C repo push origin main"}, Path(".")), ["vcs.push"])
        self.assertEqual(infer("shell", {"command": "git -c user.name=x reset --hard"}, Path(".")), ["vcs.write"])
        self.assertEqual(infer("shell", {"command": "npm i lodash"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "make flash"}, Path(".")), ["device"])
        self.assertEqual(infer("shell", {"command": "cmake --build build --target flash"}, Path(".")), ["device"])
        self.assertEqual(infer("shell", {"command": "pio run --target upload"}, Path(".")), ["device"])
        self.assertEqual(infer("shell", {"command": "git.exe push origin main"}, Path(".")), ["vcs.push"])
        self.assertEqual(infer("shell", {"command": "sudo git -C repo push origin main"}, Path(".")), ["vcs.push"])
        self.assertEqual(infer("shell", {"command": "FOO=bar make flash"}, Path(".")), ["device"])
        self.assertEqual(infer("shell", {"command": "pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python3 -m pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python -m pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "py -m pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python3.13 -m pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python3.13.exe -m pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python -X utf8 -m pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python -m pip list"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": "python -m pip show x"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": "python -m pip download x"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": "python script.py"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": "python3 -mpip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "python -m pip.__main__ install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "py -3 -mpip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "sh -c 'pip install requests'"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "bash -c 'pip install requests'"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "bash -lc 'npm install lodash'"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "sh -c 'git push origin main'"}, Path(".")), ["vcs.push"])
        self.assertEqual(infer("shell", {"command": "bash -c 'make flash'"}, Path(".")), ["device"])
        self.assertEqual(infer("shell", {"command": "zsh -c 'git push origin main'"}, Path(".")), ["vcs.push"])
        self.assertEqual(infer("shell", {"command": "eval 'pip install requests'"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "cmd /c pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "powershell -Command pip install requests"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "timeout 5 pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "nice pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "nohup pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "env -i pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "sudo -u root pip install x"}, Path(".")), ["pkg.install"])
        self.assertEqual(infer("shell", {"command": "bash -c 'echo hi'"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": "sh -c 'ls'"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": "eval $cmd"}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": 'eval "$cmd"'}, Path(".")), [])
        self.assertEqual(infer("edit", {"file_path": "/tmp/outside.py"}, Path(".")), ["write.expand"])

        self.assertEqual(infer("shell", {"command": 'grep -r "ssh" docs/'}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": 'rg "git push" README.md'}, Path(".")), [])
        self.assertEqual(infer("shell", {"command": 'echo "curl"'}, Path(".")), [])

    def test_policy_blocks_symlink_rbac_bypass_and_allows_quoted_pytest_k(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            test_file = root / "tests" / "test_secret.py"
            test_file.write_text("assert True\n", encoding="utf-8")
            symlink = root / "src" / "sneaky.py"
            symlink.symlink_to(test_file)

            solus = MegatronusCircuitBreaker(_role("solus-prime").permissions, workspace_root=root)
            effect, _ = solus.verify_tool_call("edit", "src/sneaky.py", "sig-sym")
            self.assertEqual(effect, PermissionEffect.DENY)

            alchemist = MegatronusCircuitBreaker(_role("alchemist").permissions, workspace_root=root)
            ok_effect, _ = alchemist.verify_tool_call("shell", 'pytest -k "a|b"', "sig-pytest")
            self.assertNotEqual(ok_effect, PermissionEffect.DENY)
            bad_effect, _ = alchemist.verify_tool_call("shell", "pytest tests | cat", "sig-pipe")
            self.assertEqual(bad_effect, PermissionEffect.DENY)

    def test_light_mode_plan_op_and_planning_tools_support_code_and_tests(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve()
            bridge = V6HostBridge(project)
            tools = bridge.planning_tools()
            self.assertIn("tests/**", tools["write_roots"]["solus-prime"])

            state = bridge.plan([
                {"node_id": "n1", "capability": "code.write", "role": "solus-prime",
                 "objective": "Fix code and test", "write_scope": ["src/app.py", "tests/test_app.py"]},
            ], "ses-light-op")
            revised = bridge.plan_op(state["run_id"], {
                "op_id": "op-1",
                "op": "add_node",
                "plan_revision": state["plan_revision"],
                "node": {
                    "node_id": "n2", "kind": "task", "capability": "doc.write",
                    "role": "alpha-trion", "objective": "Document fix",
                    "write_scope": ["README.md"],
                    "acceptance": ["documented"], "verifiers": ["scope_guard"],
                },
            })
            self.assertEqual(revised["plan_revision"], state["plan_revision"] + 1)


if __name__ == "__main__":
    unittest.main()
