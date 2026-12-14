import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cybertron.graph import PlanNode
from cybertron.host_v6 import HostBridgeError, V6HostBridge
from cybertron.host_v6_cli import main as cli_main


def node(**overrides):
    values = {
        "node_id": "n1", "kind": "task", "capability": "doc.write",
        "role": "alpha-trion", "objective": "write docs",
        "write_scope": ("README.md",),
        "acceptance": ("docs written",), "verifiers": ("scope_guard",),
        "requires": ("write.expand",),
    }
    values.update(overrides)
    return PlanNode(**values)


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        project = Path(self.temp.name)
        (project / ".cybertron").mkdir(parents=True, exist_ok=True)
        (project / ".cybertron" / "project.json").write_text('{"governance_mode": "strict"}', encoding="utf-8")
        self.bridge = V6HostBridge(project)
        self.plan = self.bridge.plan(node().to_dict(), "host-session",
                                     objective="write docs")
        self.run_id = self.plan["run_id"]

    def tearDown(self):
        self.temp.cleanup()

    def request(self, **overrides):
        payload = {"run_id": self.run_id, "node_id": "n1", "kind": "write.expand",
                   "scope": {"paths": ["/tmp/out.md"]}, "reason": "outside write"}
        payload.update(overrides)
        return self.bridge.grant_request(**payload)

    def test_before_requires_a_grant(self):
        result = self.bridge.before(self.run_id, "n1", "alpha-trion",
                                    self.bridge._card(node()), "call-1")
        self.assertTrue(result["rejected"])
        self.assertEqual(result["needs_grant"], ["write.expand"])

    def test_only_human_can_approve_and_grant_is_single_use(self):
        request = self.request()
        with self.assertRaises(HostBridgeError):
            self.bridge.grant_approve(self.run_id, request["request_id"],
                                      approver="model")
        grant = self.bridge.grant_approve(self.run_id, request["request_id"])
        self.assertEqual(grant["status"], "active")
        self.assertEqual(grant["issued_by"], "human")
        self.assertTrue(grant["binding_sha256"])

        first = self.bridge.before(self.run_id, "n1", "alpha-trion",
                                   self.bridge._card(node()), "call-1")
        self.assertNotIn("rejected", first)
        self.assertIsNone(self.bridge.check_grant(
            self.run_id, "n1", "write.expand", {"paths": ["/tmp/out.md"]}))

    def test_scope_mismatch_and_revoke(self):
        request = self.request(scope={"paths": ["/tmp/out.md"]})
        grant = self.bridge.grant_approve(self.run_id, request["request_id"])
        self.assertIsNotNone(self.bridge.check_grant(
            self.run_id, "n1", "write.expand", {"paths": ["/tmp/out.md"]}))
        self.assertIsNone(self.bridge.check_grant(
            self.run_id, "n1", "write.expand", {"paths": ["/tmp/other.md"]}))
        self.bridge.grant_revoke(self.run_id, grant["grant_id"], "not needed")
        self.assertIsNone(self.bridge.check_grant(
            self.run_id, "n1", "write.expand", {"paths": ["/tmp/out.md"]}))

    def test_deny_and_pending_state(self):
        request = self.request()
        self.bridge.grant_deny(self.run_id, request["request_id"], "no")
        grants = self.bridge.grants(self.run_id)
        self.assertTrue(any(item.get("status") == "denied" for item in grants))
        with self.assertRaises(HostBridgeError):
            self.bridge.grant_approve(self.run_id, request["request_id"])

    def test_unknown_kind_and_node_are_rejected(self):
        with self.assertRaises(HostBridgeError):
            self.request(kind="root")
        with self.assertRaises(HostBridgeError):
            self.request(node_id="missing")

    def test_state_exposes_grants(self):
        self.request()
        state = self.bridge.state(self.run_id)
        self.assertTrue(state["grants"])
        self.assertEqual(state["grants"][0]["status"], "pending")

    def test_cli_grant_approve_preserves_requested_run_mode(self):
        req = self.bridge.grant_request(self.run_id, "n1", "write.expand", mode="run")
        buf = io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(json.dumps({
            "run_id": self.run_id, "request_id": req["request_id"],
            "approver": "human", "via": "opencode.permission",
        }))), redirect_stdout(buf):
            rc = cli_main(["grant_approve", "--project", self.temp.name])
        self.assertEqual(rc, 0)
        granted = json.loads(buf.getvalue())
        self.assertEqual(granted["mode"], "run")
        self.assertEqual(granted["max_uses"], 10)

    def test_dispatch_once_grant_covers_git_add_and_commit_without_leaking_to_next_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = V6HostBridge(Path(directory))
            vector = PlanNode("commit_n", "task", "vcs.checkpoint", "vector-prime",
                              "stage and commit", acceptance=("committed",),
                              verifiers=("scope_guard",), requires=("vcs.write",))
            plan = bridge.plan(vector.to_dict(), "host-session", objective="commit")
            run_id = plan["run_id"]
            req = bridge.grant_request(run_id, "commit_n", "vcs.write", mode="once")
            bridge.grant_approve(run_id, req["request_id"])

            started = bridge.before(run_id, "commit_n", "vector-prime",
                                    bridge._card(vector), "call-commit-1")
            self.assertNotIn("rejected", started)
            bridge.after(run_id, "call-commit-1", started["token"], "child-1", "completed", 10)
            bridge.bind(run_id, "call-commit-1", started["token"], "child-1", [])

            add_gate = bridge.gate_tool(run_id, "commit_n", "shell",
                                        {"command": "git add -- src/a.py"},
                                        call_id="call-commit-1")
            self.assertEqual(add_gate["action"], "allow")
            self.assertTrue(add_gate.get("dispatch_grant"))

            commit_gate = bridge.gate_tool(run_id, "commit_n", "shell",
                                           {"command": "git commit -m 'feat: a'"},
                                           call_id="call-commit-1")
            self.assertEqual(commit_gate["action"], "allow")

            # Finish dispatch 1 (simulate failure so node retries); dispatch 2 must require a new grant.
            bridge.finish(run_id, started["token"], "child-1",
                          call_id="call-commit-1", child_error=True)
            retry = bridge.before(run_id, "commit_n", "vector-prime",
                                  bridge._card(vector), "call-commit-2")
            self.assertTrue(retry["rejected"])
            self.assertEqual(retry["needs_grant"], ["vcs.write"])

    def test_delete_path_honors_dispatch_dangerous_confirm_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            target = project / "tmp_del"
            target.mkdir()
            (target / "a.txt").write_text("x", encoding="utf-8")
            bridge = V6HostBridge(project)
            node_obj = PlanNode("del_n", "task", "code.write", "solus-prime",
                                "delete tmp", write_scope=(str(target),),
                                acceptance=("deleted",), verifiers=("scope_guard",),
                                requires=("dangerous.confirm",))
            plan = bridge.plan(node_obj.to_dict(), "host-session", objective="del",
                               access_mode="danger-full-access")
            run_id = plan["run_id"]
            req = bridge.grant_request(run_id, "del_n", "dangerous.confirm", mode="once")
            bridge.grant_approve(run_id, req["request_id"])
            started = bridge.before(run_id, "del_n", "solus-prime",
                                    bridge._card(node_obj), "call-del-1")
            self.assertNotIn("rejected", started)
            res = bridge.delete_path(run_id, "del_n", str(target), call_id="call-del-1")
            self.assertEqual(res["status"], "deleted")
            self.assertFalse(target.exists())

    def test_once_pkg_install_grant_does_not_cover_another_command_in_the_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = V6HostBridge(Path(directory))
            node_obj = PlanNode("deps", "task", "build.config", "nexus-prime", "install",
                                acceptance=("installed",), verifiers=("scope_guard",))
            plan = bridge.plan(node_obj.to_dict(), "host", objective="deps")
            run_id = plan["run_id"]
            started = bridge.before(run_id, "deps", "nexus-prime", bridge._card(node_obj), "call-1")
            self.assertNotIn("rejected", started)
            command = "npm install lodash"
            digest = hashlib.sha256(command.encode()).hexdigest()
            request = bridge.grant_request(run_id, "deps", "pkg.install", mode="once",
                                           scope={"command_sha256": digest})
            bridge.grant_approve(run_id, request["request_id"])
            allowed = bridge.gate_tool(run_id, "deps", "shell", {"command": command}, call_id="call-1")
            self.assertEqual(allowed["action"], "allow")
            self.assertNotIn("dispatch_grant", allowed)
            leaked = bridge.gate_tool(run_id, "deps", "shell",
                                      {"command": "npm install left-pad"}, call_id="call-1")
            self.assertEqual(leaked["action"], "needs_grant")
            self.assertEqual(leaked["kinds"], ["pkg.install"])
            again = bridge.gate_tool(run_id, "deps", "shell", {"command": command}, call_id="call-1")
            self.assertEqual(again["action"], "needs_grant")
            without_call = bridge.gate_tool(run_id, "deps", "shell", {"command": "npm install chalk"})
            self.assertEqual(without_call["action"], "needs_grant")

    def test_once_delete_grant_does_not_cover_another_path_in_the_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / ".cybertron").mkdir()
            (project / ".cybertron" / "project.json").write_text(
                '{"governance_mode": "strict"}', encoding="utf-8")
            (project / "src").mkdir()
            approved = project / "src" / "approved.txt"
            other = project / "src" / "other.txt"
            approved.write_text("keep-approved", encoding="utf-8")
            other.write_text("keep-other", encoding="utf-8")
            bridge = V6HostBridge(project)
            node_obj = PlanNode("w", "task", "code.write", "solus-prime", "delete one file",
                                write_scope=("src/approved.txt", "src/other.txt"),
                                acceptance=("deleted",), verifiers=("scope_guard",))
            plan = bridge.plan(node_obj.to_dict(), "host", objective="delete")
            run_id = plan["run_id"]
            started = bridge.before(run_id, "w", "solus-prime", bridge._card(node_obj), "call-1")
            self.assertNotIn("rejected", started)
            request = bridge.grant_request(
                run_id, "w", "dangerous.confirm", mode="once",
                scope={"path": str(approved.resolve())})
            bridge.grant_approve(run_id, request["request_id"])
            deleted = bridge.delete_path(run_id, "w", "src/approved.txt", call_id="call-1")
            self.assertEqual(deleted["status"], "deleted")
            self.assertFalse(approved.exists())
            blocked = bridge.delete_path(run_id, "w", "src/other.txt", call_id="call-1")
            self.assertEqual(blocked["status"], "needs_grant")
            self.assertEqual(blocked["kind"], "dangerous.confirm")
            self.assertEqual(other.read_text(encoding="utf-8"), "keep-other")

    def test_dispatch_start_once_grant_still_covers_same_kind_until_dispatch_ends(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = V6HostBridge(Path(directory))
            vector = PlanNode("commit_n", "task", "vcs.checkpoint", "vector-prime",
                              "stage and commit", acceptance=("committed",),
                              verifiers=("scope_guard",), requires=("vcs.write",))
            plan = bridge.plan(vector.to_dict(), "host", objective="commit")
            run_id = plan["run_id"]
            request = bridge.grant_request(run_id, "commit_n", "vcs.write", mode="once")
            bridge.grant_approve(run_id, request["request_id"])
            started = bridge.before(run_id, "commit_n", "vector-prime",
                                    bridge._card(vector), "call-keep")
            self.assertNotIn("rejected", started)
            bridge.after(run_id, "call-keep", started["token"], "child-1", "completed", 10)
            bridge.bind(run_id, "call-keep", started["token"], "child-1", [])
            for command in ("git add -- src/a.py", "git commit -m 'feat: a'"):
                gate = bridge.gate_tool(run_id, "commit_n", "shell", {"command": command},
                                        call_id="call-keep")
                self.assertEqual(gate["action"], "allow", command)
                self.assertTrue(gate.get("dispatch_grant"), command)
            push = bridge.gate_tool(run_id, "commit_n", "shell",
                                    {"command": "git push origin main"}, call_id="call-keep")
            self.assertEqual(push["action"], "needs_grant")
            self.assertEqual(push["kinds"], ["vcs.push"])
            used = [item for item in bridge.grants(run_id) if item.get("kind") == "vcs.write"]
            self.assertEqual(used[0]["uses"], 1)
            self.assertEqual(used[0]["status"], "used")
            bridge.finish(run_id, started["token"], "child-1", call_id="call-keep", child_error=True)
            retry = bridge.before(run_id, "commit_n", "vector-prime",
                                  bridge._card(vector), "call-next")
            self.assertTrue(retry["rejected"])
            self.assertEqual(retry["needs_grant"], ["vcs.write"])

    def test_scoped_run_and_standing_grants_still_check_each_command(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = V6HostBridge(Path(directory))
            node_obj = PlanNode("deps", "task", "build.config", "nexus-prime", "install",
                                acceptance=("installed",), verifiers=("scope_guard",))
            plan = bridge.plan(node_obj.to_dict(), "host", objective="deps")
            run_id = plan["run_id"]
            bridge.before(run_id, "deps", "nexus-prime", bridge._card(node_obj), "call-1")
            lodash = "npm install lodash"
            digest = hashlib.sha256(lodash.encode()).hexdigest()
            for mode in ("run", "standing"):
                with self.subTest(mode=mode):
                    request = bridge.grant_request(
                        run_id, "deps", "pkg.install", mode=mode,
                        scope={"command_sha256": digest})
                    grant = bridge.grant_approve(run_id, request["request_id"])
                    allowed = bridge.gate_tool(run_id, "deps", "shell", {"command": lodash},
                                               call_id="call-1")
                    self.assertEqual(allowed["action"], "allow")
                    repeat = bridge.gate_tool(run_id, "deps", "shell", {"command": lodash},
                                              call_id="call-1")
                    self.assertEqual(repeat["action"], "allow")
                    other = bridge.gate_tool(run_id, "deps", "shell",
                                             {"command": "npm install left-pad"}, call_id="call-1")
                    self.assertEqual(other["action"], "needs_grant")
                    bridge.grant_revoke(run_id, grant["grant_id"])

    def test_revoked_dispatch_start_grant_stops_covering(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = V6HostBridge(Path(directory))
            vector = PlanNode("commit_n", "task", "vcs.checkpoint", "vector-prime",
                              "commit", acceptance=("committed",),
                              verifiers=("scope_guard",), requires=("vcs.write",))
            plan = bridge.plan(vector.to_dict(), "host", objective="commit")
            run_id = plan["run_id"]
            request = bridge.grant_request(run_id, "commit_n", "vcs.write", mode="once")
            approved = bridge.grant_approve(run_id, request["request_id"])
            started = bridge.before(run_id, "commit_n", "vector-prime",
                                    bridge._card(vector), "call-revoke")
            self.assertNotIn("rejected", started)
            bridge.grant_revoke(run_id, approved["grant_id"], "withdrawn")
            revoked = bridge.gate_tool(run_id, "commit_n", "shell",
                                       {"command": "git add -- src/a.py"}, call_id="call-revoke")
            self.assertEqual(revoked["action"], "needs_grant")

    def test_expired_dispatch_start_grant_stops_covering(self):
        with tempfile.TemporaryDirectory() as directory:
            bridge = V6HostBridge(Path(directory))
            vector = PlanNode("commit_n", "task", "vcs.checkpoint", "vector-prime",
                              "commit", acceptance=("committed",),
                              verifiers=("scope_guard",), requires=("vcs.write",))
            plan = bridge.plan(vector.to_dict(), "host", objective="commit")
            run_id = plan["run_id"]
            request = bridge.grant_request(run_id, "commit_n", "vcs.write", mode="once")
            bridge.grant_approve(run_id, request["request_id"])
            started = bridge.before(run_id, "commit_n", "vector-prime",
                                    bridge._card(vector), "call-expire")
            self.assertNotIn("rejected", started)

            class _Later(datetime):
                @classmethod
                def now(cls, tz=None):
                    return datetime.now(tz) + timedelta(hours=9)

            with patch("cybertron.host_v6.datetime", _Later):
                expired = bridge.gate_tool(run_id, "commit_n", "shell",
                                           {"command": "git add -- src/a.py"}, call_id="call-expire")
            self.assertEqual(expired["action"], "needs_grant")


if __name__ == "__main__":
    unittest.main()
