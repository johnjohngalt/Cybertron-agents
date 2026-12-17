"""OpenCode host bridge for validated native subagent dispatch.

The host owns child sessions. This module owns plan validation, workspace diff,
and the event ledger. A returned background tool call never completes a node.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from functools import wraps
from pathlib import Path
from typing import Any, Mapping

from .access import (DEFAULT_ACCESS_MODE, fold_path_part, hard_denied, is_external_scope,
                     normalize_access_mode, resolve_scope, slugify_title)
from .graph import GraphRejected, PlanGraph, PlanNode, _scope_allowed
from .authority import can_escalate, denied_for_reviewer
from .fenced_shell import ShellRejected, run_fenced_shell
from .gates import Risk, diff_facts, diff_preview, risk_floor
from .grants import (GRANT_KINDS, IRREVERSIBLE_KINDS, MAX_TTL_SECONDS, GrantRejected, binding_hash,
                     clamp_ttl, covers, normalize_constraints, normalize_kind,
                     normalize_scope)
from .intent import Intent, IntentRejected, coverage
from .interceptor import classify
from .knowledge import read_knowledge_summary
from .milestones import (MilestoneError, attach_stage_run, create_milestone,
                         list_milestones, load_milestone, record_stage_checkpoint,
                         sync_milestone)
from .project_config import (ProjectConfig, ProjectConfigError, effective_write_roots,
                             load_project_config, project_extra_write_roots)
from .toolgate import infer as infer_grants, python_pip_package
from .learning import (TemplateRejected, distill_template, instantiate, is_request_class,
                       list_templates, load_template, request_class_of, save_template)
from .metrics import MetricsError, collect, render_panel, run_metrics, summarize, template_summary
from .profiles import (CHECK_TARGETS, PROFILE_TOOLS, CheckRejected, available_check_targets,
                       check_inputs_digest, detect_profile, has_discoverable_python_tests,
                       run_check, verification_tools)
from .scope_guard import FileState, ScopeGuard, Snapshot
from .scheduler_v6 import affected_subgraph, dispatchable, scopes_overlap
from .worktree import (WorktreeError, commit_worktree_changes, create_worktree,
                       has_parallel_writers, is_git_repo, merge_worktree_branch,
                       remove_worktree)


class HostBridgeError(RuntimeError):
    pass


class PlanValidationError(HostBridgeError):
    def __init__(self, findings: list[dict]) -> None:
        self.findings = findings
        super().__init__("; ".join(
            f"{finding['node_id']}: {finding['message']}" if finding.get("node_id") else finding["message"]
            for finding in findings
        ))


_LOCK_STATE = threading.local()
_STRICT_ONCE_KINDS = frozenset({"device", "deploy", "vcs.push", "dangerous.confirm"})


def _serialized(method):
    """Serialize run mutations across plugin bridge processes (re-entrant per thread)."""
    @wraps(method)
    def locked(self, run_id, *args, **kwargs):
        lock_path = str(self._dir(run_id) / ".lock")
        held = getattr(_LOCK_STATE, "held", None)
        if held is None:
            held = {}
            _LOCK_STATE.held = held
        if held.get(lock_path, 0) > 0:
            held[lock_path] += 1
            try:
                return method(self, run_id, *args, **kwargs)
            finally:
                held[lock_path] -= 1
        with Path(lock_path).open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            held[lock_path] = 1
            try:
                return method(self, run_id, *args, **kwargs)
            finally:
                held.pop(lock_path, None)
    return locked


def require_isolated_workspace(project: Path, access_mode: str = DEFAULT_ACCESS_MODE) -> None:
    """Reject a user-home workspace before it can create an undispatchable run.

    A whole-home snapshot is both unbounded and semantically wrong: every
    Desktop/Downloads/Library path is outside the project write model, and a
    socket or unreadable file under the home directory used to abort every
    dispatch.  The supported setup is one isolated project directory.
    """
    if access_mode in {"read-only", "danger-full-access"}:
        # Read-only never writes and full mode is explicitly user-authorized;
        # neither needs a bounded workspace snapshot, so home is acceptable.
        return
    resolved = Path(project).resolve()
    if resolved == Path("/").resolve() or resolved == Path.home().resolve():
        raise HostBridgeError(
            "project workspace is the user home directory; Cybertron requires an "
            "isolated project directory. Open OpenCode inside a project folder "
            "(for example ~/projects/<name>) and retry. Paths outside the project "
            "(Desktop, Downloads, Library) are not Cybertron workspace writes.")


_DISPATCH_END_EVENTS = {"node.completed", "node.failed", "node.blocked", "node.cancelled"}


def _peer_was_concurrent(events: list[dict], peer_id: str, current_start: int) -> bool:
    """True when a peer node's active window overlaps the current dispatch.

    A peer that reached a terminal state before the current dispatch started
    is not concurrent; its writes are already part of the current baseline and
    may not be excluded from verification.
    """
    starts = [index for index, event in enumerate(events)
              if event["type"] == "dispatch.started" and event.get("node_id") == peer_id]
    if not starts:
        return False
    last_start = starts[-1]
    if last_start > current_start:
        return True
    ends = [index for index in range(last_start + 1, len(events))
            if events[index]["type"] in _DISPATCH_END_EVENTS
            and events[index].get("node_id") == peer_id]
    return not ends or ends[-1] > current_start


_run_counter = itertools.count()


def _new_ledger_id() -> str:
    """Create an event identifier when the QA sandbox denies /dev/urandom."""
    if os.environ.get("CYBERTRON_SANDBOX") == "1":
        return str(uuid.uuid5(uuid.NAMESPACE_URL,
                              f"{time.time_ns()}:{os.getpid()}:{next(_run_counter)}"))
    return str(uuid.uuid4())


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _encode(snapshot: Snapshot) -> bytes:
    payload = {name: {"kind": state.kind, "mode": state.mode,
                      "content": base64.b64encode(state.content).decode("ascii")}
               for name, state in snapshot.entries.items()}
    return json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()


def _decode(data: bytes) -> Snapshot:
    raw = json.loads(data)
    return Snapshot({name: FileState(value["kind"], base64.b64decode(value["content"]), value["mode"])
                     for name, value in raw.items()})


_RISK_ORDER = {
    "document": 0,
    "code": 1,
    "interface": 2,
    "firmware": 3,
    "device": 4,
}


class V6HostBridge:
    def __init__(self, project: Path) -> None:
        self.project = Path(project).resolve()
        self.runs = self.project / ".cybertron" / "runs"
        if (self.project / ".cybertron").is_symlink() or self.runs.is_symlink():
            raise HostBridgeError("run storage may not be a symlink")

    def _dir(self, run_id: str) -> Path:
        if not isinstance(run_id, str) or not run_id:
            raise HostBridgeError("invalid run ID")
        canonical: str | None = None
        try:
            canonical = str(uuid.UUID(run_id))
            if canonical == run_id:
                direct = self.runs / run_id
                if direct.is_dir() and not direct.is_symlink():
                    return direct
        except (TypeError, ValueError):
            canonical = None
        if self.runs.is_dir() and not self.runs.is_symlink():
            if canonical is not None:
                for candidate in self.runs.iterdir():
                    if candidate.is_symlink() or not candidate.is_dir():
                        continue
                    metadata = candidate / "run.json"
                    if not metadata.is_file() or metadata.is_symlink():
                        continue
                    try:
                        data = json.loads(metadata.read_text())
                    except (OSError, ValueError):
                        continue
                    if data.get("run_id") == canonical:
                        return candidate
                raise HostBridgeError("run does not exist or is unsafe")
            if "/" not in run_id and "\\" not in run_id and ".." not in run_id:
                direct_slug = self.runs / run_id
                metadata = direct_slug / "run.json"
                if (direct_slug.is_dir() and not direct_slug.is_symlink()
                        and metadata.is_file() and not metadata.is_symlink()):
                    return direct_slug
            if re.fullmatch(r"[0-9a-fA-F]{8}[0-9a-fA-F-]*", run_id):
                prefix = run_id.lower()
                matches: list[Path] = []
                for candidate in self.runs.iterdir():
                    if candidate.is_symlink() or not candidate.is_dir():
                        continue
                    metadata = candidate / "run.json"
                    if not metadata.is_file() or metadata.is_symlink():
                        continue
                    try:
                        data = json.loads(metadata.read_text())
                    except (OSError, ValueError):
                        continue
                    cand_id = data.get("run_id")
                    if isinstance(cand_id, str) and cand_id.lower().startswith(prefix):
                        matches.append(candidate)
                if len(matches) == 1:
                    return matches[0]
                if len(matches) > 1:
                    raise HostBridgeError("ambiguous run ID prefix")
                raise HostBridgeError("run does not exist or is unsafe")
        if canonical is not None:
            raise HostBridgeError("run does not exist or is unsafe")
        raise HostBridgeError("invalid run ID")

    def _canonical_run_id(self, run_id: str) -> str:
        run_dir = self._dir(run_id)
        metadata = run_dir / "run.json"
        if metadata.is_file() and not metadata.is_symlink():
            try:
                stored = json.loads(metadata.read_text()).get("run_id")
                if isinstance(stored, str) and stored:
                    return stored
            except (OSError, ValueError):
                pass
        return run_id

    @staticmethod
    def _card(node: PlanNode) -> str:
        scope = ", ".join(node.write_scope) or "(read only)"
        if node.external_scope:
            scope = f"{scope}; external: {', '.join(node.external_scope)}"
        return f"[{node.node_id}] {node.capability} | {scope}"

    def _external_paths(self, node: PlanNode) -> list[str]:
        return [str(Path(os.path.abspath(self.project / Path(scope).expanduser())))
                for scope in node.external_scope]

    def _host(self, run_id: str) -> str:
        run_file = self._dir(run_id) / "run.json"
        if not run_file.is_file() or run_file.is_symlink():
            return "opencode"
        try:
            return json.loads(run_file.read_text()).get("host", "opencode")
        except (OSError, ValueError):
            return "opencode"

    def _graph(self, run_id: str) -> PlanGraph:
        return PlanGraph.from_dict(json.loads((self._dir(run_id) / "plan.json").read_text()))

    def _append(self, run_id: str, kind: str, **fields: Any) -> None:
        path = self._dir(run_id) / "events.jsonl"
        event = {"type": kind, "utc": _utc(), **fields}
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")

    def events(self, run_id: str) -> list[dict]:
        path = self._dir(run_id) / "events.jsonl"
        try:
            return [json.loads(line) for line in path.read_text().splitlines() if line]
        except (ValueError, TypeError) as exc:
            raise HostBridgeError("event log is corrupt") from exc

    def _workspace_digest(self) -> str:
        snapshot = ScopeGuard(self.project, ()).snapshot()
        visible = {name: (state.kind, state.mode, state.sha256)
                   for name, state in snapshot.entries.items()
                   if not name.startswith((".git/", ".cybertron/runs/"))
                   and name not in {".git", ".cybertron/runs"}}
        return _hash(json.dumps(visible, sort_keys=True).encode())

    def _check_inputs_digest(self, target: str) -> str:
        return check_inputs_digest(self.project, target)

    @staticmethod
    def _grant_time(value: str) -> datetime:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    @_serialized
    def grant_request(self, run_id: str, node_id: str, kind: str,
                      scope: dict | None = None, constraints: dict | None = None,
                      reason: str = "", ttl_seconds: int | None = None,
                      mode: str | None = None) -> dict:
        self._dir(run_id)
        try:
            kind = normalize_kind(kind)
            scope = normalize_scope(scope)
            constraints = normalize_constraints(constraints)
            ttl = clamp_ttl(ttl_seconds)
        except GrantRejected as exc:
            raise HostBridgeError(str(exc)) from exc
        cfg = self._project_config()
        if mode is None:
            mode = "once" if (kind in IRREVERSIBLE_KINDS or cfg.is_strict) else "run"
        if mode not in {"once", "run", "standing"}:
            raise HostBridgeError("grant mode must be once, run, or standing")
        if mode == "standing" and (cfg.is_strict or kind in _STRICT_ONCE_KINDS):
            raise HostBridgeError(
                f"{kind} cannot use standing grants"
                if kind in _STRICT_ONCE_KINDS else
                "strict governance mode forbids standing grants")
        if kind in _STRICT_ONCE_KINDS and cfg.is_strict and mode != "once":
            raise HostBridgeError(f"strict governance mode requires once grant for {kind}")
        if not (node_id == "*" and kind == "dangerous.confirm"):
            graph = self._graph(run_id)
            if not isinstance(node_id, str) or node_id not in graph.nodes:
                raise HostBridgeError("grant request needs a node in this run")
            role = graph.nodes[node_id].role
            if not can_escalate(role, kind):
                raise HostBridgeError(f"role {role!r} cannot escalate {kind!r}")
        request_id = _new_ledger_id()
        self._append(run_id, "grant.requested", request_id=request_id,
                     node_id=node_id, grant_kind=kind, scope=scope,
                     constraints=constraints, reason=(reason or "")[:500],
                     ttl_seconds=ttl, mode=mode, requested_utc=_utc())
        return {"request_id": request_id, "run_id": run_id, "node_id": node_id,
                "kind": kind, "status": "pending", "scope": scope,
                "constraints": constraints, "ttl_seconds": ttl, "mode": mode}

    @_serialized
    def grant_approve(self, run_id: str, request_id: str, *,
                      approver: str = "human", via: str = "host",
                      mode: str | None = None, ttl_seconds: int | None = None) -> dict:
        if approver != "human":
            raise HostBridgeError("only a human approval may issue a grant")
        if mode is None:
            mode = None  # resolved from the request below
        if mode is not None and mode not in {"once", "run", "standing"}:
            raise HostBridgeError("grant mode must be once, run, or standing")
        events = self.events(run_id)
        requested = next((event for event in events
                          if event["type"] == "grant.requested"
                          and event.get("request_id") == request_id), None)
        if requested is None:
            raise HostBridgeError("grant request does not exist")
        if any(event["type"] in {"grant.granted", "grant.denied"}
               and event.get("request_id") == request_id for event in events):
            raise HostBridgeError("grant request already resolved")
        mode = mode or requested.get("mode", "once")
        if mode not in {"once", "run", "standing"}:
            raise HostBridgeError("grant mode must be once, run, or standing")
        cfg = self._project_config()
        kind = requested["grant_kind"]
        if mode == "standing" and (cfg.is_strict or kind in _STRICT_ONCE_KINDS):
            raise HostBridgeError(
                f"{kind} cannot use standing grants"
                if kind in _STRICT_ONCE_KINDS else
                "strict governance mode forbids standing grants")
        if kind in _STRICT_ONCE_KINDS and cfg.is_strict and mode != "once":
            raise HostBridgeError(f"strict governance mode requires once grant for {kind}")
        try:
            ttl = clamp_ttl(ttl_seconds if ttl_seconds is not None
                            else requested.get("ttl_seconds"))
        except GrantRejected as exc:
            raise HostBridgeError(str(exc)) from exc
        now = datetime.now(timezone.utc)
        cap = self._grant_time(requested["requested_utc"]) + timedelta(seconds=MAX_TTL_SECONDS)
        expires = min(now + timedelta(seconds=ttl), cap)
        grant_id = _new_ledger_id()
        grant = {
            "grant_id": grant_id, "request_id": request_id,
            "run_id": run_id, "node_id": requested["node_id"],
            "kind": requested["grant_kind"], "scope": requested.get("scope") or {},
            "constraints": requested.get("constraints") or {},
            "mode": mode, "max_uses": 1 if mode == "once" else (10 if mode == "run" else 1000),
            "issued_by": "human", "issued_via": via,
            "issued_utc": now.isoformat(), "expires_utc": expires.isoformat(),
            "absolute_expires_utc": cap.isoformat(),
            "nonce": request_id,
        }
        grant["binding_sha256"] = binding_hash(
            run_id, grant["node_id"], grant["kind"], grant["scope"],
            grant["constraints"], grant["nonce"])
        payload = {key: value for key, value in grant.items()
                   if key not in {"kind", "run_id"}}
        payload["grant_kind"] = grant["kind"]
        self._append(run_id, "grant.granted", **payload)
        return {**grant, "status": "active", "uses": 0}

    @_serialized
    def grant_deny(self, run_id: str, request_id: str, reason: str = "") -> dict:
        events = self.events(run_id)
        requested = next((event for event in events
                          if event["type"] == "grant.requested"
                          and event.get("request_id") == request_id), None)
        if requested is None:
            raise HostBridgeError("grant request does not exist")
        if any(event["type"] in {"grant.granted", "grant.denied"}
               and event.get("request_id") == request_id for event in events):
            raise HostBridgeError("grant request already resolved")
        self._append(run_id, "grant.denied", request_id=request_id,
                     node_id=requested.get("node_id"),
                     grant_kind=requested.get("grant_kind"),
                     reason=(reason or "")[:500])
        return {"request_id": request_id, "node_id": requested.get("node_id"),
                "kind": requested.get("grant_kind"), "status": "denied", "reason": reason}

    @_serialized
    def grant_revoke(self, run_id: str, grant_id: str, reason: str = "") -> dict:
        existing = next((grant for grant in self.grants(run_id)
                         if grant["grant_id"] == grant_id), None)
        if existing is None:
            raise HostBridgeError("grant does not exist")
        self._append(run_id, "grant.revoked", grant_id=grant_id,
                     reason=(reason or "")[:500])
        return {"grant_id": grant_id, "status": "revoked", "reason": reason}

    def grants(self, run_id: str) -> list[dict]:
        events = self.events(run_id)
        requests = {event["request_id"]: event for event in events
                    if event["type"] == "grant.requested"}
        resolved = {event["request_id"] for event in events
                    if event["type"] in {"grant.granted", "grant.denied"}}
        denied = {event["request_id"] for event in events
                  if event["type"] == "grant.denied"}
        grants: list[dict] = []
        for event in events:
            if event["type"] != "grant.granted":
                continue
            grant = {key: event.get(key) for key in (
                "grant_id", "request_id", "run_id", "node_id", "scope",
                "constraints", "mode", "max_uses", "issued_by", "issued_via",
                "issued_utc", "expires_utc", "absolute_expires_utc",
                "nonce", "binding_sha256")}
            grant["kind"] = event.get("grant_kind")
            grant["uses"] = sum(1 for item in events
                                if item["type"] == "grant.used"
                                and item.get("grant_id") == grant["grant_id"])
            revoked = any(item["type"] == "grant.revoked"
                          and item.get("grant_id") == grant["grant_id"] for item in events)
            now = datetime.now(timezone.utc)
            if grant["mode"] == "standing":
                used = [item["used_utc"] for item in events
                        if item["type"] == "grant.used"
                        and item.get("grant_id") == grant["grant_id"]]
                anchor = self._grant_time(max(used)) if used else self._grant_time(grant["issued_utc"])
                absolute = self._grant_time(grant["absolute_expires_utc"])
                expires = min(anchor + timedelta(seconds=8 * 60 * 60), absolute)
            else:
                expires = self._grant_time(grant["expires_utc"])
            expired = expires < now
            if revoked:
                grant["status"] = "revoked"
            elif grant["uses"] >= grant["max_uses"]:
                grant["status"] = "used"
            elif expired:
                grant["status"] = "expired"
            else:
                grant["status"] = "active"
            grants.append(grant)
        for request_id, request in requests.items():
            if request_id not in resolved:
                grants.append({**request, "kind": request.get("grant_kind"),
                               "status": "pending"})
            elif request_id in denied:
                grants.append({**request, "kind": request.get("grant_kind"),
                               "status": "denied"})
        return grants

    def active_grants(self, run_id: str) -> list[dict]:
        return [grant for grant in self.grants(run_id) if grant["status"] == "active"]

    def check_grant(self, run_id: str, node_id: str, kind: str,
                    scope: dict | None = None) -> dict | None:
        try:
            kind = normalize_kind(kind)
            scope = normalize_scope(scope)
        except GrantRejected as exc:
            raise HostBridgeError(str(exc)) from exc
        for grant in self.active_grants(run_id):
            if covers(grant, node_id, kind, scope):
                return grant
        return None

    @_serialized
    def consume_grant(self, run_id: str, grant_id: str, node_id: str,
                      call_id: str | None = None) -> dict:
        grant = next((item for item in self.active_grants(run_id)
                      if item["grant_id"] == grant_id), None)
        if grant is None:
            raise HostBridgeError("grant is not active")
        self._append(run_id, "grant.used", grant_id=grant_id, node_id=node_id,
                     grant_kind=grant["kind"], call_id=call_id, used_utc=_utc())
        return {**grant, "uses": grant["uses"] + 1}

    def _dispatch_has_grant(self, run_id: str, node_id: str, kind: str,
                            call_id: str | None) -> bool:
        """Return True when before() already consumed a valid grant for this dispatch.

        Dispatch-wide reuse is only for a grant consumed at dispatch start for the
        node's declared requires. before() appends grant.used and then
        dispatch.started. A once-grant consumed later by gate_tool or delete_path
        approves that one command or path; recording its call_id must not cover
        every later call of the same kind. call_id on those later events stays
        for the audit trail.
        """
        if not call_id:
            return False
        events = self.events(run_id)
        started_index = next((index for index, event in enumerate(events)
                              if event["type"] == "dispatch.started"
                              and event.get("call_id") == call_id
                              and event.get("node_id") == node_id), None)
        if started_index is None:
            return False
        if any(event["type"] in _DISPATCH_END_EVENTS and event.get("call_id") == call_id
               for event in events):
            return False
        used_grants = [event.get("grant_id") for index, event in enumerate(events)
                       if index < started_index
                       and event["type"] == "grant.used" and event.get("call_id") == call_id
                       and event.get("node_id") == node_id and event.get("grant_kind") == kind]
        if not used_grants:
            return False
        revoked = {event.get("grant_id") for event in events if event["type"] == "grant.revoked"}
        granted_by_id = {event.get("grant_id"): event for event in events
                         if event["type"] == "grant.granted"}
        now = datetime.now(timezone.utc)
        for grant_id in used_grants:
            if not grant_id or grant_id in revoked:
                continue
            grant = granted_by_id.get(grant_id)
            if grant is None:
                continue
            if grant.get("mode") == "standing":
                used = [item["used_utc"] for item in events
                        if item["type"] == "grant.used" and item.get("grant_id") == grant_id]
                anchor = self._grant_time(max(used)) if used else self._grant_time(grant["issued_utc"])
                absolute = self._grant_time(grant["absolute_expires_utc"])
                expires = min(anchor + timedelta(seconds=8 * 60 * 60), absolute)
            else:
                expires = self._grant_time(grant["expires_utc"])
            if expires >= now:
                return True
        return False

    @_serialized
    def check(self, run_id: str, target: str, call_id: str | None = None,
              node_id: str | None = None, child_session_id: str | None = None) -> dict:
        if target not in available_check_targets(self.project):
            raise HostBridgeError("invalid check target")
        graph = self._graph(run_id)
        planned = graph.planned_verification
        diagnostic = False
        if planned:
            node = graph.nodes.get(node_id)
            state = self.state(run_id)
            events = self.events(run_id)
            diagnostic = node is not None and node.capability == "diagnose"
            if (node is None or node.check_target != target
                    or not any(entry["call_id"] == call_id and entry["node_id"] == node_id
                               and child_session_id and entry["child_session_id"] == child_session_id
                               for entry in state["active_dispatches"])
                    or not any(event["type"] == "dispatch.bound" and event.get("call_id") == call_id
                               for event in events)):
                raise HostBridgeError("check requires its bound native verification child")
            if any(event["type"] in {"gate.check", "diagnostic.check"} and event.get("call_id") == call_id
                   for event in events):
                raise HostBridgeError("this verification attempt already has a check receipt")
        started_event = None
        if call_id is not None:
            if not isinstance(call_id, str) or not call_id:
                raise HostBridgeError("call_id must be a nonempty string")
            started_event = next((event for event in self.events(run_id)
                                  if event["type"] == "dispatch.started"
                                  and event.get("call_id") == call_id), None)
            if started_event is None:
                raise HostBridgeError("no matching dispatch for call_id")
            if node_id is not None and node_id != started_event.get("node_id"):
                raise HostBridgeError("node_id differs from the bound dispatch")
            node_id = started_event.get("node_id")
        elif node_id is not None:
            if not isinstance(node_id, str) or not node_id:
                raise HostBridgeError("node_id must be a nonempty string")
            if node_id not in self._graph(run_id).nodes:
                raise HostBridgeError("node_id is not part of this run")
            current = self.state(run_id)
            active = {entry["node_id"] for entry in current["active_dispatches"]}
            completed = {item["node_id"] for item in current["nodes"]
                         if item["status"] == "completed"}
            if node_id not in current["ready_nodes"] and node_id not in active \
                    and node_id not in completed:
                raise HostBridgeError("node is not ready, active, or completed")
        check_root = Path(started_event["worktree_path"]) if started_event and started_event.get("worktree_path") else self.project
        result = self._run_check(run_id, graph, target, [node_id], call_id=call_id,
                                 diagnostic=diagnostic, project_root=check_root)
        return {**result, "run_id": run_id, "state": self.state(run_id)}

    def _run_check(self, run_id: str, graph: PlanGraph, target: str,
                   node_ids: list[str | None], *, call_id: str | None = None,
                   diagnostic: bool = False, inline: bool = False,
                   project_root: Path | None = None) -> dict:
        cfg = self._project_config()
        root = project_root or self.project
        inputs_before = check_inputs_digest(root, target)
        reusable = next((event for event in reversed(self.events(run_id))
                         if event["type"] in {"gate.check", "diagnostic.check"}
                         and event["gate"] == target
                         and event.get("inputs_sha256") == inputs_before
                         and event["status"] in {"pass", "fail"}
                         and event.get("receipts") and event.get("check_id")), None) if graph.adaptive_verification else None
        if reusable:
            result = {key: reusable[key] for key in ("status", "profile", "diagnostic", "receipts")}
            result["target"] = target
        else:
            try:
                result = run_check(root, target, in_place=cfg.in_place_checks)
            except (CheckRejected, OSError, ValueError) as exc:
                if not graph.planned_verification:
                    raise
                result = {"status": "unavailable", "profile": None, "target": target,
                          "diagnostic": str(exc), "receipts": []}
        inputs_after = check_inputs_digest(root, target)
        inputs_checked = result.get("inputs_sha256", inputs_before)
        if inputs_before != inputs_after or inputs_checked != inputs_after:
            result = {**result, "status": "stale"}
        receipts = result["receipts"]
        last = receipts[-1] if receipts else None
        diagnosis = result.get("diagnostic") or (last["output"][-4000:] if last and result["status"] != "pass" else None)
        check_id = reusable["check_id"] if reusable else _new_ledger_id()
        for node_id in node_ids:
            self._append(run_id, "diagnostic.check" if diagnostic else "gate.check",
                         gate=target, status=result["status"], inline=inline, check_id=check_id,
                         reused=bool(reusable),
                         profile=result["profile"], node_id=node_id, call_id=call_id,
                         plan_revision=graph.revision, diagnostic=diagnosis, receipt={
                             key: last[key] for key in ("source", "command", "exit", "utc", "sha256")
                         } if last else None, receipts=receipts,
                         inputs_sha256=inputs_checked, input_target=target)
        return {**result, "check_id": check_id, "reused": bool(reusable)}

    @_serialized
    def verify_pending(self, run_id: str, *, retry: bool = False) -> dict:
        """Settle outstanding fixed checks after the active writers have returned."""
        state = self.state(run_id)
        checks = state.get("pending_checks", [])
        if (not checks or state.get("pending_merges")
                or any(node["write_scope"] or node["external_scope"]
                       for node in state["nodes"] if node["status"] == "running")
                or not state["review_current"]
                or state["status"] == "superseded"):
            return state
        graph = self._graph(run_id)
        targets: dict[str, list[str | None]] = {}
        for check in checks:
            if check["status"] == "pending" or retry and check["can_retry"]:
                targets.setdefault(check["target"], []).append(check["node_id"])
        for target, node_ids in targets.items():
            self._run_check(run_id, graph, target, node_ids, inline=True)
        self._maybe_complete(run_id)
        return self._publish_plan(self.state(run_id))

    @_serialized
    def fenced_shell(self, run_id: str, call_id: str, child_session_id: str,
                     role: str, commands: object, cwd: str = ".") -> dict:
        state = self.state(run_id)
        graph = self._graph(run_id)
        active = next((entry for entry in state["active_dispatches"]
                       if entry["call_id"] == call_id and child_session_id
                       and entry["child_session_id"] == child_session_id), None)
        events = self.events(run_id)
        if (state["host"] not in {"opencode", "dsh"} or state["access_mode"] != "workspace-write"
                or not state["review_current"] or state["status"] != "running" or active is None
                or not any(event["type"] == "dispatch.bound" and event["call_id"] == call_id
                           and event["child_session_id"] == child_session_id for event in events)):
            raise HostBridgeError("cy_shell requires an active, verified project child")
        node = graph.nodes[active["node_id"]]
        if node.role != role or node.kind not in {"task", "review"} or node.check_target:
            raise HostBridgeError("cy_shell is not permitted for this node and role")
        started = next((event for event in reversed(events)
                        if event["type"] == "dispatch.started" and event.get("call_id") == call_id), {})
        shell_root = Path(started["worktree_path"]) if started.get("worktree_path") else self.project
        try:
            result = run_fenced_shell(shell_root, role, commands, cwd)
        except (ShellRejected, OSError) as exc:
            self._append(run_id, "shell.rejected", node_id=node.node_id, call_id=call_id,
                         role=role, plan_revision=graph.revision, diagnostic=str(exc))
            raise HostBridgeError(str(exc)) from exc
        self._append(run_id, "shell.executed", node_id=node.node_id, call_id=call_id,
                     role=role, plan_revision=graph.revision,
                     **{key: result[key] for key in ("cwd", "status", "inputs_sha256", "source_intact")},
                     receipts=[{key: value for key, value in item.items() if key != "output"}
                               for item in result["receipts"]])
        return result

    def capabilities(self) -> dict:
        from .graph import CAPABILITY_CATALOG
        return {capability: sorted(roles)
                for capability, roles in CAPABILITY_CATALOG.items()}

    def _project_config(self) -> ProjectConfig:
        try:
            return load_project_config(self.project)
        except ProjectConfigError as exc:
            raise HostBridgeError(str(exc)) from exc

    def planning_tools(self) -> dict:
        from .registry import PRIME_ROLES
        cfg = self._project_config()
        write_roots = {}
        for name in PRIME_ROLES:
            roots = effective_write_roots(self.project, name, cfg)
            if name == "solus-prime" and cfg.allow_code_test_combined:
                test_roots = tuple(dict.fromkeys(("tests/**", *cfg.test_roots)))
                roots = tuple(dict.fromkeys((*roots, *test_roots)))
            if roots:
                write_roots[name] = list(roots)
        return {"roles": self.capabilities(),
                "checks": verification_tools(self.project, require_sandbox=not cfg.in_place_checks),
                "write_roots": write_roots,
                "governance_mode": cfg.governance_mode,
                "project_config": cfg.summary(),
                "knowledge": read_knowledge_summary(self.project),
                "reviews": {"review.l1": "micronus-prime", "review.l2": "liege-maximo"},
                "diagnosis": {"kind": "task", "capability": "diagnose", "role": "quintus-prime",
                              "check_targets": ["test", "sim"]},
                "acceptance": {"kind": "verify", "capability": "accept", "role": "megatronus",
                               "receipt": "kernel", "tool": "cy_verify"}}

    @_serialized
    def planning_handoff(self, run_id: str, parent_session_id: str) -> dict:
        state = self.state(run_id)
        if state["active_dispatches"] or state["status"] in {"completed", "superseded"}:
            raise HostBridgeError("replanning requires a settled, unfinished run")
        if not any(action.get("agent") == "thirteenth" for action in state["next_actions"]):
            raise HostBridgeError("the run has no pending replanning action")
        self._append(run_id, "plan.handoff", parent_session_id=parent_session_id,
                     plan_revision=state["plan_revision"], feedback=state["replan_feedback"],
                     repair_feedback=state["repair_feedback"])
        return state

    @_serialized
    def verify_acceptance(self, run_id: str, call_id: str, child_session_id: str,
                          passed: bool, findings: str) -> dict:
        state = self.state(run_id)
        graph = self._graph(run_id)
        active = next((entry for entry in state["active_dispatches"]
                       if entry["call_id"] == call_id
                       and entry["child_session_id"] == child_session_id), None)
        events = self.events(run_id)
        if (active is None or graph.nodes[active["node_id"]].capability != "accept"
                or not any(event["type"] == "dispatch.bound" and event.get("call_id") == call_id
                           for event in events)):
            raise HostBridgeError("acceptance requires its bound native verification child")
        node_id = active["node_id"]
        if type(passed) is not bool or not isinstance(findings, str) or not findings.strip():
            raise HostBridgeError("acceptance requires a verdict and findings")
        unmet = [item["id"] for item in state["intent_coverage"]
                 if not item["satisfied"] and not (
                     item["evidence"] == "receipt" and node_id in item["covered_by"])]
        if passed and unmet:
            raise HostBridgeError("acceptance evidence is missing for: " + ", ".join(unmet))
        if passed and graph.adaptive_verification and set(state["pending_gates"]) - {"accept"}:
            raise HostBridgeError("required verification must pass before independent acceptance")
        result = {"passed": passed, "findings": findings[:4000],
                  "criteria": state["intent_coverage"],
                  **({"verified_inputs": state["verified_inputs"]} if graph.adaptive_verification else {})}
        self._append(run_id, "acceptance.checked", node_id=node_id, call_id=call_id,
                     plan_revision=graph.revision, **result)
        return result

    @_serialized
    def observe_review_read(self, run_id: str, call_id: str, child_session_id: str,
                            path: str, output_sha256: str) -> None:
        graph = self._graph(run_id)
        if not graph.planned_verification:
            return
        active = next((entry for entry in self.state(run_id)["active_dispatches"]
                       if entry["call_id"] == call_id and entry["child_session_id"] == child_session_id), None)
        if (active is None or graph.nodes[active["node_id"]].kind != "review"
                or not any(event["type"] == "dispatch.bound" and event.get("call_id") == call_id
                           for event in self.events(run_id))):
            return
        target = Path(path)
        try:
            relative = target.relative_to(self.project).as_posix()
        except ValueError:
            return
        if (denied_for_reviewer(relative) or hard_denied(relative) or not target.is_file()
                or target.resolve() != target or not re.fullmatch(r"[a-f0-9]{64}", output_sha256)):
            return
        self._append(run_id, "review.read", node_id=active["node_id"], call_id=call_id,
                     role=graph.nodes[active["node_id"]].role, path=relative,
                     output_sha256=output_sha256, file_sha256=_hash(target.read_bytes()),
                     plan_revision=graph.revision)

    @staticmethod
    def _apply_satisfies_map(node_objects: list[PlanNode],
                             satisfies_map: dict | None) -> None:
        if satisfies_map is None:
            return
        if not isinstance(satisfies_map, dict):
            raise HostBridgeError("satisfies must be an object")
        by_id = {node.node_id: node for node in node_objects}
        for node_id, done_ids in satisfies_map.items():
            if node_id not in by_id:
                raise HostBridgeError(f"satisfies refers to unknown node {node_id!r}")
            if not isinstance(done_ids, (list, tuple)) or any(
                    not isinstance(item, str) or not item for item in done_ids):
                raise HostBridgeError(f"satisfies for {node_id!r} must be a string list")
            by_id[node_id].satisfies = tuple(done_ids)

    @_serialized
    def delete_path(self, run_id: str, node_id: str, path: str,
                    *, call_id: str | None = None) -> dict:
        """Delete exactly one declared node path after a dangerous.confirm grant."""
        if not isinstance(path, str) or not path:
            raise HostBridgeError("delete path must be a nonempty string")
        graph = self._graph(run_id)
        node = graph.nodes.get(node_id)
        if node is None:
            raise HostBridgeError("delete path needs a node in this run")
        events = self.events(run_id)
        workspace = self.project
        if call_id is not None:
            started = next((event for event in reversed(events)
                            if event["type"] == "dispatch.started" and event.get("call_id") == call_id), None)
            if started is not None:
                if started.get("node_id") != node_id:
                    raise HostBridgeError("delete call_id does not match node_id")
                if started.get("worktree_path"):
                    workspace = Path(started["worktree_path"]).resolve()
        else:
            active_wt = next((
                event["worktree_path"] for event in reversed(events)
                if event["type"] == "dispatch.started" and event.get("node_id") == node_id
                and event.get("worktree_path")
                and not any(end["type"] in _DISPATCH_END_EVENTS and end.get("call_id") == event.get("call_id")
                            for end in events)
            ), None)
            if active_wt:
                workspace = Path(active_wt).resolve()
        raw_path = Path(path)
        target = raw_path.resolve() if raw_path.is_absolute() else (workspace / raw_path).resolve()
        inside_workspace = target == workspace or workspace in target.parents
        if inside_workspace and target != workspace:
            rel = target.relative_to(workspace).as_posix()
            guard = ScopeGuard(workspace, node.write_scope, access_mode=graph.access_mode,
                               host_manages_state=True)
            is_dir_target = target.is_dir() and not target.is_symlink()
            allowed_in_ws = guard._allowed(rel, is_dir=is_dir_target)
            if not allowed_in_ws and graph.access_mode == "danger-full-access":
                allowed_set = {resolve_scope(scope, workspace) for scope in node.write_scope}
                allowed_in_ws = target in allowed_set
            if not allowed_in_ws:
                raise HostBridgeError("delete path is outside the node write_scope")
        else:
            allowed_set = {resolve_scope(scope, workspace) for scope in node.write_scope}
            if target not in allowed_set:
                raise HostBridgeError("delete path is outside the node write_scope")
        forbidden = {Path("/"), Path.home().resolve(),
                     Path(self.project).resolve(), workspace}
        protected_parts = {fold_path_part(name) for name in (".git", ".opencode", ".cybertron")}
        if target in forbidden or any(fold_path_part(part) in protected_parts
                                      for part in target.parts):
            raise HostBridgeError("delete path is hard-denied")
        if not self._dispatch_has_grant(run_id, node_id, "dangerous.confirm", call_id):
            grant = self.check_grant(run_id, node_id, "dangerous.confirm", {"path": str(target)})
            if grant is None:
                cfg = self._project_config()
                if cfg.allow_project_delete_without_grant and inside_workspace:
                    rel = target.relative_to(workspace).as_posix()
                    if not target.exists() and not target.is_symlink():
                        self._append(run_id, "delete.absent", node_id=node_id, path=str(target))
                        return {"status": "absent", "path": str(target)}
                    tracked = False
                    if is_git_repo(workspace):
                        import subprocess
                        chk = subprocess.run(["git", "ls-files", "--error-unmatch", "--", rel],
                                             cwd=workspace, capture_output=True, text=True, check=False)
                        tracked = chk.returncode == 0
                    if target.is_symlink():
                        target.unlink()
                    elif target.is_dir():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                    self._append(run_id, "delete.performed", node_id=node_id, path=str(target),
                                 via="light_reversible")
                    hint = (f"git checkout -- {rel}" if tracked or not is_git_repo(workspace)
                            else f"git checkout -- {rel} (untracked file: non-recoverable via git)")
                    return {"status": "deleted", "path": str(target),
                            "recoverable_hint": hint}
                return {"status": "needs_grant", "node_id": node_id,
                        "kind": "dangerous.confirm"}
            self.consume_grant(run_id, grant["grant_id"], node_id, call_id)
        if not target.exists() and not target.is_symlink():
            self._append(run_id, "delete.absent", node_id=node_id, path=str(target))
            return {"status": "absent", "path": str(target)}
        if target.is_symlink():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        self._append(run_id, "delete.performed", node_id=node_id, path=str(target))
        return {"status": "deleted", "path": str(target)}

    @staticmethod
    def _gate_scope(kind: str, tool: str, payload: Mapping[str, Any] | str | None,
                    project: Path) -> dict[str, Any]:
        if kind == "write.expand" and isinstance(payload, Mapping):
            raw_path = next((payload.get(k) for k in ("filePath", "file_path", "path", "file")
                             if isinstance(payload.get(k), str)), None)
            if raw_path:
                target = Path(raw_path)
                resolved = target.resolve() if target.is_absolute() else (Path(project) / target).resolve()
                return {"paths": [str(resolved)]}
        command = (payload if isinstance(payload, str)
                   else (payload.get("command") or payload.get("cmd")) if isinstance(payload, Mapping)
                   else None)
        if isinstance(command, str) and command.strip():
            scope: dict[str, Any] = {
                "command": command.strip(),
                "command_sha256": _hash(command.strip().encode()),
            }
            if kind == "pkg.install":
                try:
                    raw = shlex.split(command)
                except ValueError:
                    raw = []
                parts = [tok for tok in raw if not tok.startswith("-")]
                if len(parts) >= 3 and parts[1].lower() in {"install", "i", "add"}:
                    scope["package"] = parts[2]
                elif len(parts) >= 2 and parts[0].lower() == "go" and parts[1].lower() in {"get", "install"} and len(parts) >= 3:
                    scope["package"] = parts[2]
                else:
                    package = python_pip_package(raw)
                    if package:
                        scope["package"] = package
            return scope
        return {"tool": tool}

    @_serialized
    def gate_tool(self, run_id: str, node_id: str, tool: str,
                  payload: dict | str | None = None,
                  *, call_id: str | None = None) -> dict:
        """Infer and enforce Grants for a concrete tool call."""
        if node_id not in self._graph(run_id).nodes:
            raise HostBridgeError("tool gate needs a node in this run")
        kinds = infer_grants(tool, payload, self.project)
        if not kinds:
            return {"action": "allow"}
        uncovered = [kind for kind in kinds
                     if not self._dispatch_has_grant(run_id, node_id, kind, call_id)]
        if not uncovered:
            return {"action": "allow", "kinds": kinds, "dispatch_grant": True}
        matched: dict[str, dict] = {}
        missing: list[str] = []
        for kind in uncovered:
            target_scope = self._gate_scope(kind, tool, payload, self.project)
            grant = self.check_grant(run_id, node_id, kind, target_scope)
            if grant is None:
                missing.append(kind)
            else:
                matched[kind] = grant
        if missing:
            self._append(run_id, "grant.required", node_id=node_id,
                         kinds=missing, tool=tool, source="inferred")
            return {"action": "needs_grant", "node_id": node_id,
                    "kinds": missing, "tool": tool}
        for kind in uncovered:
            self.consume_grant(run_id, matched[kind]["grant_id"], node_id, call_id)
        return {"action": "allow", "kinds": kinds}

    @_serialized
    def intercept(self, run_id: str, tool: str, payload: dict | None = None,
                  node_id: str | None = None) -> dict:
        """Apply the full-access execution interceptor before a tool runs."""
        state = self.state(run_id)
        if state["access_mode"] != "danger-full-access":
            return {"action": "allow", "mode": state["access_mode"]}
        verdict = classify(tool, payload)
        if not verdict["dangerous"]:
            self._append(run_id, "interceptor.allowed", tool=tool,
                         command_sha256=verdict["command_sha256"],
                         access_mode=state["access_mode"])
            return {"action": "allow", "mode": state["access_mode"],
                    "command_sha256": verdict["command_sha256"]}
        scope = {"command_sha256": verdict["command_sha256"]}
        grant = self.check_grant(run_id, "*", "dangerous.confirm", scope)
        if grant is None and node_id is not None:
            # A node-level dangerous.confirm approval covers this node's
            # dangerous action; the command hash is still recorded below.
            grant = self.check_grant(run_id, node_id, "dangerous.confirm", scope)
        if grant is not None:
            self.consume_grant(run_id, grant["grant_id"], "*", None)
            self._append(run_id, "interceptor.confirmed", tool=tool,
                         command_sha256=verdict["command_sha256"],
                         reason=verdict["reason"])
            return {"action": "allow", "mode": state["access_mode"],
                    "confirmed": True, "command_sha256": verdict["command_sha256"]}
        self._append(run_id, "interceptor.confirm_required", tool=tool,
                     command_sha256=verdict["command_sha256"],
                     reason=verdict["reason"], category=verdict["category"])
        return {"action": "confirm", "mode": state["access_mode"],
                "command_sha256": verdict["command_sha256"],
                "reason": verdict["reason"], "category": verdict["category"],
                "instruction": ("call cy_escalate with kind=dangerous.confirm, "
                                "node_id='*', scope.command_sha256, then cy_ask")}

    @staticmethod
    def _assert_write_roles(nodes: list[PlanNode]) -> None:
        from .registry import THIRTEEN_PRIMES_REGISTRY
        profiles = {prime.agent_id: prime for prime in THIRTEEN_PRIMES_REGISTRY}
        for node in nodes:
            if not (node.write_scope or node.external_scope):
                continue
            profile = profiles.get(node.role)
            if profile is None:
                raise HostBridgeError(f"unknown role {node.role!r}")
            if not any(rule.action in {"write", "edit"}
                       and rule.effect.value == "allow"
                       for rule in profile.permissions):
                raise HostBridgeError(
                    f"role {node.role!r} has no write/edit permission for a write_scope node {node.node_id!r}")

    def plan(self, node_data: dict | list[dict] | None, host_session_id: str, *,
             request_class: str | None = None, template_id: str | None = None,
             objective: str = "", write_scope: list[str] | None = None,
             test_scope: list[str] | None = None, skip: list[str] | None = None,
             access_mode: str | None = None, session_title: str = "",
             slug: str = "", host: str = "opencode",
             intent: dict | None = None,
             satisfies_map: dict | None = None,
             parent_run_id: str | None = None,
             supersedes_run_id: str | None = None,
             change_reason: str = "",
             seed_from_run_id: str | None = None,
             planned_verification: bool = False, gates: list[str] | None = None,
             adaptive_verification: bool = False,
             require_approval: bool = False) -> dict:
        if not isinstance(host_session_id, str) or not host_session_id:
            raise HostBridgeError("host session ID is required")
        if host not in {"opencode", "dsh"}:
            raise HostBridgeError("host must be opencode or dsh")
        try:
            mode = normalize_access_mode(access_mode)
        except ValueError as exc:
            raise HostBridgeError(str(exc)) from exc
        requested_mode = access_mode
        intent_obj = None
        if intent is not None:
            try:
                intent_obj = Intent.from_dict(intent)
            except IntentRejected as exc:
                raise HostBridgeError(str(exc)) from exc
        if parent_run_id is not None:
            self._dir(parent_run_id)
        if seed_from_run_id is not None:
            self._dir(seed_from_run_id)
            if node_data is not None or template_id is not None:
                raise HostBridgeError("seed_from_run_id cannot combine with nodes or a template")
        if supersedes_run_id is not None:
            old = self.state(supersedes_run_id)
            if old["active_dispatches"] or old["status"] == "running":
                raise HostBridgeError("cannot supersede a run with an active dispatch")
            if old["status"] == "superseded":
                raise HostBridgeError("run is already superseded")
            if old["status"] == "completed":
                supersedes_run_id = None
        if intent_obj is not None and template_id is not None and satisfies_map is None:
            raise HostBridgeError("intent with a template_id seed requires a satisfies map")
        cfg = self._project_config()
        extra_roots = project_extra_write_roots(self.project, cfg)
        if seed_from_run_id is not None:
            old = self._graph(seed_from_run_id)
            node_objects = [
                PlanNode(
                    node_id=source.node_id, kind=source.kind,
                    capability=source.capability, role=source.role,
                    objective=source.objective,
                    depends_on=tuple(source.depends_on),
                    read_scope=tuple(source.read_scope),
                    write_scope=tuple(source.write_scope),
                    external_scope=tuple(source.external_scope),
                    acceptance=tuple(source.acceptance),
                    verifiers=tuple(source.verifiers),
                    budget=dict(source.budget),
                    check_target=source.check_target,
                )
                for source in old.nodes.values()
            ]
            self._apply_satisfies_map(node_objects, satisfies_map)
            graph_seed = PlanGraph(node_objects, access_mode=mode, intent=intent_obj,
                                   extra_write_roots=extra_roots,
                                   allow_code_test_combined=cfg.allow_code_test_combined)
        elif template_id is not None:
            try:
                template = load_template(self.project, template_id)
                graph_seed = instantiate(template, objective=objective,
                                         target_scope=tuple(write_scope or ()),
                                         test_scope=tuple(test_scope or ()),
                                         skip=tuple(skip or ()))
            except TemplateRejected as exc:
                raise HostBridgeError(str(exc)) from exc
            node_objects = list(graph_seed.nodes.values())
            if requested_mode is None:
                mode = graph_seed.access_mode
            self._apply_satisfies_map(node_objects, satisfies_map)
            graph_seed = PlanGraph(node_objects, access_mode=mode, intent=intent_obj,
                                   extra_write_roots=extra_roots,
                                   allow_code_test_combined=cfg.allow_code_test_combined)
            request_class = request_class or template["request_class"]
        else:
            raw_nodes = node_data if isinstance(node_data, list) else [node_data]
            if cfg.is_light:
                normalized_nodes = []
                for item in raw_nodes:
                    if isinstance(item, Mapping):
                        entry = dict(item)
                        entry.setdefault("kind", "task")
                        entry.setdefault("write_scope", [])
                        entry.setdefault("verifiers", ["scope_guard"])
                        if not entry.get("acceptance"):
                            entry["acceptance"] = [str(entry.get("objective") or "Task completed")]
                        normalized_nodes.append(entry)
                    else:
                        normalized_nodes.append(item)
                raw_nodes = normalized_nodes
            try:
                node_objects = [PlanNode.from_dict(data) for data in raw_nodes]
                self._apply_satisfies_map(node_objects, satisfies_map)
                graph_seed = PlanGraph(node_objects, access_mode=mode, intent=intent_obj,
                                       extra_write_roots=extra_roots,
                                       allow_code_test_combined=cfg.allow_code_test_combined)
            except (GraphRejected, TypeError) as exc:
                raise HostBridgeError(str(exc)) from exc
        graph_seed.adaptive_verification = adaptive_verification and host in {"opencode", "dsh"} and mode == "workspace-write"
        graph_seed.planned_verification = planned_verification or graph_seed.adaptive_verification
        graph_seed.gates = list(gates or ())
        graph_seed.validate()
        require_isolated_workspace(self.project, mode)
        if any(node.status != "pending" for node in node_objects):
            raise HostBridgeError("new plan nodes must be pending")
        if request_class is None:
            request_class = request_class_of(graph_seed.nodes.values())
        if request_class is not None and not is_request_class(request_class):
            raise HostBridgeError("invalid request_class")
        if not isinstance(objective, str):
            raise HostBridgeError("objective must be a string")
        if host == "opencode":
            for node in graph_seed.nodes.values():
                paths = [Path(p) for p in self._external_paths(node)]
                canonical = [p.parent.resolve() / p.name for p in paths]
                if any(p.is_symlink() for p in paths) or any(
                        p == self.project or self.project in p.parents or hard_denied(str(p))
                        for p in canonical):
                    raise HostBridgeError("external scope must name a non-protected path outside the project")
                node.external_scope = tuple(dict.fromkeys(map(str, canonical)))
            graph_seed.validate()
        review = self._plan_review(graph_seed, host=host)
        if not review["approved"]:
            raise PlanValidationError(review["blocking"])
        exact_file = host == "opencode" and self._exact_file(graph_seed) and not require_approval
        nodes = [node.to_dict() for node in graph_seed.nodes.values()]
        # A run ID is an identifier, not a secret. The macOS verification
        # sandbox denies /dev/urandom, so uuid4 would make tests fail there.
        run_id = str(uuid.uuid5(uuid.NAMESPACE_URL,
                                f"{self.project}:{time.time_ns()}:{os.getpid()}:{next(_run_counter)}"))
        title = (session_title or "").strip() or objective.strip()
        base_slug = slugify_title(slug or title, fallback="run")
        self.runs.mkdir(parents=True, exist_ok=True)
        suffix = 1
        while True:
            slug = base_slug if suffix == 1 else f"{base_slug}-{suffix}"
            directory = self.runs / slug
            try:
                directory.mkdir(parents=True, exist_ok=False)
                break
            except FileExistsError:
                suffix += 1
        plan_data = json.dumps(graph_seed.to_dict(), ensure_ascii=False).encode()
        (directory / "plan.json").write_bytes(plan_data)
        (directory / "run.json").write_text(json.dumps({
            "run_id": run_id, "title": title[:200], "slug": slug,
            "host_session_id": host_session_id, "access_mode": mode, "host": host,
            "evidence_level": ("kernel-receipt" if host == "opencode" else "host-approved"),
            "created_utc": _utc(),
            "parent_run_id": parent_run_id,
            "supersedes_run_id": supersedes_run_id,
            "change_reason": change_reason[:500],
            "seed_from_run_id": seed_from_run_id,
            "require_approval": bool(require_approval),
        }, ensure_ascii=False))
        (directory / "events.jsonl").touch()
        self._append(run_id, "plan.created", node_id=nodes[0]["node_id"] if len(nodes) == 1 else None,
                     node_ids=[node["node_id"] for node in nodes],
                     host_session_id=host_session_id, plan_revision=graph_seed.revision,
                     plan_sha256=_hash(plan_data),
                     request_class=request_class, template_id=template_id,
                     skipped_capabilities=list(skip or ()),
                     access_mode=mode, title=title[:200], slug=slug,
                     request=objective.strip(),
                     intent=intent_obj.to_dict() if intent_obj else None,
                     done_ids=sorted(intent_obj.done_ids) if intent_obj else [],
                     parent_run_id=parent_run_id,
                     supersedes_run_id=supersedes_run_id,
                     change_reason=change_reason[:500],
                     seed_from_run_id=seed_from_run_id,
                     require_approval=bool(require_approval))
        self._append(run_id, "plan.reviewed", reviewer="kernel",
                     plan_revision=graph_seed.revision, plan_sha256=_hash(plan_data),
                     approved=True, findings=review["findings"])
        if supersedes_run_id is not None:
            self._mark_superseded(supersedes_run_id, run_id, change_reason)
        if exact_file:
            node = next(iter(graph_seed.nodes.values()))
            if node.write_scope:
                relative = node.write_scope[0]
                target = self.project / relative
                if (target.is_file() and not target.is_symlink()
                        and target.resolve() == target and target.stat().st_nlink == 1
                        and _hash(target.read_bytes()) == node.expected_content_sha256):
                    self._append(run_id, "node.completed", node_id=node.node_id,
                                 outcome="completed_without_change",
                                 artifacts={relative: node.expected_content_sha256},
                                 evidence={"source": "kernel", "command": "check-file-content",
                                           "exit": 0, "utc": _utc(),
                                           "sha256": node.expected_content_sha256})
                    self._maybe_complete(run_id)
        result = self.state(run_id)
        result["template_reused"] = template_id is not None
        result["request_class"] = request_class
        result["skipped_capabilities"] = list(skip or ())
        result["available_templates"] = self.template_hints(request_class)
        result["access_mode"] = mode
        result["governance_mode"] = cfg.governance_mode
        result["title"] = title[:200]
        result["slug"] = slug
        return self._publish_plan(result)

    @staticmethod
    def _exact_file(graph: PlanGraph) -> bool:
        if graph.access_mode != "workspace-write" or len(graph.nodes) != 1 or graph.gates:
            return False
        node = next(iter(graph.nodes.values()))
        local_file = (len(node.write_scope) == 1 and node.capability in {"doc.write", "code.write"})
        external_file = (len(node.external_scope) == 1 and not node.write_scope
                         and Path(node.external_scope[0]).suffix in {".md", ".txt"})
        return (node.kind == "task" and node.expected_content_sha256 is not None
                and (local_file or external_file and node.capability == "doc.write")
                and not node.requires and node.verifiers == ("scope_guard",)
                and (graph.intent is None or
                     all(item.evidence == "artifact" and item.id in node.satisfies
                         for item in graph.intent.done)))

    def _mark_superseded(self, old_run_id: str, new_run_id: str,
                         reason: str) -> None:
        directory = self._dir(old_run_id)
        run_file = directory / "run.json"
        data = json.loads(run_file.read_text())
        data["superseded_by"] = new_run_id
        data["superseded_utc"] = _utc()
        data["supersede_reason"] = (reason or "")[:500]
        run_file.write_text(json.dumps(data, ensure_ascii=False))
        self._append(old_run_id, "run.superseded", superseded_by=new_run_id,
                     reason=(reason or "")[:500])

    def _plan_review(self, graph: PlanGraph, *, host: str) -> dict:
        """Validate the evidence and scope of a candidate plan."""
        findings: list[dict] = []
        blocking: list[dict] = []

        def add(severity: str, code: str, message: str, node_id: str | None = None) -> None:
            finding = {"severity": severity, "code": code, "message": message}
            if node_id is not None:
                finding["node_id"] = node_id
            findings.append(finding)
            if severity == "blocking":
                blocking.append(finding)

        if not graph.nodes:
            add("blocking", "graph.empty", "the plan requires at least one node")
        tools = verification_tools(self.project, require_sandbox=not self._project_config().in_place_checks) if graph.planned_verification else {}
        valid_targets = available_check_targets(self.project)
        test_tool = tools.get("test", {})
        python_tests_missing = (test_tool.get("profile") == "python"
                                and not has_discoverable_python_tests(self.project))
        gate_nodes = {"scope_guard": list(graph.nodes.values())}
        _MANIFEST_NAMES = ("pyproject.toml", "requirements", "package.json", "package-lock.json",
                           "pnpm-lock.yaml", "yarn.lock", "Cargo.toml", "Cargo.lock", "go.mod", "go.sum")
        for node in graph.nodes.values():
            valid_kinds = {"task", "review", "verify"} if graph.planned_verification else {"task", "review"}
            if (node.kind not in valid_kinds or node.role in {"prima", "thirteenth"}
                    or node.capability in {"device.op", "deploy"}
                    or node.capability == "accept" and node.kind != "verify"):
                add("blocking", "node.dispatch", "node has no executable host binding", node.node_id)
            try:
                self._assert_write_roles([node])
            except HostBridgeError as exc:
                add("blocking", "node.write_scope", str(exc), node.node_id)
            if (node.expected_content_sha256 is not None
                    and node.capability in {"code.write", "code.refactor", "code.port", "code.transform", "test.write"}
                    and not node.external_scope):
                add("blocking", "node.expected_content",
                    "expected_content is reserved for exact-text single-file document or external deliveries; "
                    "omit expected_content on code/test implementation nodes so the worker's real "
                    "implementation is not rejected by a hidden SHA-256 mismatch",
                    node.node_id)
            if (node.role == "nexus-prime"
                    and any(any(name in scope for name in _MANIFEST_NAMES) for scope in node.write_scope)
                    and "pkg.install" not in node.requires):
                add("warning", "grant.pkg_install_advised",
                    "dependency install commands require requires=['pkg.install'] and cy_escalate approval",
                    node.node_id)
            if not node.acceptance:
                add("blocking", "node.acceptance", "node has no acceptance criteria", node.node_id)
            inline_targets = set(node.verifiers) & valid_targets.keys()
            allowed = {"scope_guard", "loop1"}
            if graph.adaptive_verification and node.kind == "task":
                allowed.update(valid_targets)
                for target in sorted(inline_targets):
                    gate_nodes.setdefault(target, []).append(node)
                    if graph.intent and valid_targets[target][0] in graph.intent.forbidden_capabilities:
                        add("blocking", "intent.capability",
                            f"{target} requires a capability forbidden by the intent", node.node_id)
                    if not tools[target]["available"]:
                        add("warning", "check.unavailable",
                            f"{target} cannot run: {tools[target]['reason']}", node.node_id)
                    elif target == "test" and python_tests_missing:
                        add("warning", "check.tests_missing",
                            "Python test needs a discoverable suite when the task settles", node.node_id)
            if "scope_guard" not in node.verifiers or set(node.verifiers) - allowed:
                invalid = sorted(set(node.verifiers) - allowed)
                detail = (f"unsupported verifiers {invalid} for kind={node.kind!r}; "
                          f"allowed={sorted(allowed)} and 'scope_guard' is required")
                add("blocking", "node.scope_guard", detail, node.node_id)
            if node.kind == "verify" and node.capability == "accept":
                dependencies = {other.node_id for other in graph.nodes.values()
                                if node.node_id != other.node_id
                                and node.node_id in affected_subgraph(graph, other.node_id)}
                accept_errors: list[str] = []
                if node.check_target:
                    accept_errors.append(
                        f"accept node must omit check_target (got {node.check_target!r})"
                    )
                if node.write_scope or node.external_scope or node.requires:
                    accept_errors.append(
                        "accept node must be read-only (write_scope=[], external_scope=[], requires=[])"
                    )
                if not dependencies:
                    accept_errors.append(
                        "accept node must depend on at least one upstream node via depends_on"
                    )
                else:
                    done_items = graph.intent.done if graph.intent else ()
                    bad_self_evidence = [
                        done.id for done in done_items
                        if done.id in node.satisfies and done.evidence != "receipt"
                        and not any(done.id in graph.nodes[dep].satisfies for dep in dependencies)
                    ]
                    uncovered_done = [
                        done.id for done in done_items
                        if done.id not in node.satisfies
                        and not any(done.id in graph.nodes[dep].satisfies for dep in dependencies)
                    ]
                    if bad_self_evidence:
                        accept_errors.append(
                            f"done criteria {bad_self_evidence} bound directly on accept node require "
                            "evidence='receipt' (or an upstream dependency satisfying them)"
                        )
                    if uncovered_done:
                        accept_errors.append(
                            f"accept node must depend (directly or transitively) on upstream nodes satisfying "
                            f"intent.done IDs {uncovered_done} (move post-accept nodes or bind their criteria upstream)"
                        )
                if accept_errors:
                    add("blocking", "accept.binding", "; ".join(accept_errors), node.node_id)
                else:
                    gate_nodes.setdefault("accept", []).append(node)
            elif node.kind == "task" and node.capability == "diagnose" and node.check_target is not None:
                check = tools.get(node.check_target)
                if (node.check_target not in {"test", "sim"} or not check or not check["available"]
                        or node.write_scope or node.external_scope or node.requires):
                    add("blocking", "diagnosis.binding",
                        "diagnostic reproduction needs an available test or simulation and a read-only node",
                        node.node_id)
            elif node.kind == "verify" or node.check_target is not None:
                check = tools.get(node.check_target)
                if (node.kind != "verify" or check is None or node.write_scope or node.external_scope
                        or node.requires or (node.capability, node.role) != valid_targets[node.check_target]):
                    add("blocking", "check.binding",
                        "verify node needs a fixed check target and its registered role, with no write scope or grants",
                        node.node_id)
                else:
                    if check["available"] or graph.adaptive_verification:
                        gate_nodes.setdefault(node.check_target, []).append(node)
                    severity = "warning" if graph.adaptive_verification else "blocking"
                    if not check["available"]:
                        add(severity, "check.unavailable",
                            f"{node.check_target} cannot run: {check['reason']}", node.node_id)
                    elif node.check_target == "test" and python_tests_missing:
                        producers = (other for other in graph.nodes.values()
                                     if node.node_id != other.node_id and
                                     node.node_id in affected_subgraph(graph, other.node_id))
                        if not any(other.capability == "test.write" and other.write_scope for other in producers):
                            add(severity, "check.tests_missing",
                                "Python test needs a discoverable test*.py module "
                                "(under tests/ when that directory exists, otherwise from the project root) "
                                "or a dependent test-writing step",
                                node.node_id)
            if node.kind == "review":
                if graph.planned_verification and (
                        node.capability not in {"review.l1", "review.l2"} or node.write_scope or node.external_scope):
                    add("blocking", "review.binding",
                        "review requires a registered L1/L2 reviewer and a read-only scope", node.node_id)
                gate_nodes.setdefault(node.capability, []).append(node)
            if node.external_scope and host == "opencode":
                paths = [Path(path) for path in self._external_paths(node)]
                if (len(paths) != 1 or any(
                        not path.parent.is_dir() or path.parent.resolve() != path.parent
                        or path.is_symlink() or
                        (path.exists() and (not path.is_file() or path.stat().st_nlink != 1))
                        for path in paths)):
                    add("blocking", "scope.external.unavailable",
                        "external write requires one regular file with an existing canonical parent",
                        node.node_id)
            for scope in node.write_scope:
                if is_external_scope(scope):
                    add("warning", "scope.external",
                        f"external write scope {scope!r} requires explicit authorization",
                        node.node_id)
        node_ids = list(graph.nodes)
        for index, left_id in enumerate(node_ids):
            left = graph.nodes[left_id]
            left_scopes = (*left.write_scope, *left.external_scope)
            if not left_scopes:
                continue
            for right_id in node_ids[index + 1:]:
                right = graph.nodes[right_id]
                right_scopes = (*right.write_scope, *right.external_scope)
                if right_scopes and scopes_overlap(left_scopes, right_scopes):
                    add("warning", "scope.overlap",
                        f"{left_id} and {right_id} share write scope; the scheduler serializes "
                        "overlapping writers, so verify the dependency order", left_id)
        if graph.intent is not None:
            covered: dict[str, list[PlanNode]] = {}
            for node in graph.nodes.values():
                for done_id in node.satisfies:
                    covered.setdefault(done_id, []).append(node)
            for done in graph.intent.done:
                if not covered.get(done.id):
                    add("warning" if graph.adaptive_verification else "blocking", "intent.done.uncovered",
                        f"done criterion {done.id!r} has no satisfying node")
                elif graph.planned_verification and not any(
                    done.evidence == "receipt"
                    or done.evidence == "artifact" and (node.write_scope or node.external_scope)
                    or done.evidence == "test" and node in (*gate_nodes.get("test", ()), *gate_nodes.get("sim", ()))
                    or done.evidence == "review" and node.kind == "review"
                    for node in covered[done.id]
                ):
                    if done.evidence == "artifact":
                        add("blocking", "intent.evidence",
                            f"done criterion {done.id!r} with evidence='artifact' requires a writing node; "
                            "for unchanged or read-only checks use evidence='review' or 'receipt' "
                            "(and forbidden_paths)",
                            covered[done.id][0].node_id)
                    elif done.evidence == "review":
                        add("blocking", "intent.evidence",
                            f"done criterion {done.id!r} with evidence='review' requires a kind='review' node; "
                            "otherwise use evidence='receipt'",
                            covered[done.id][0].node_id)
                    else:
                        add("warning" if graph.adaptive_verification else "blocking",
                            "intent.evidence", f"done criterion {done.id!r} needs an achievable "
                            f"{done.evidence} receipt", covered[done.id][0].node_id)
            forbidden_capabilities = set(graph.intent.forbidden_capabilities)
            for node in graph.nodes.values():
                if node.capability in forbidden_capabilities:
                    add("blocking", "intent.capability",
                        f"capability {node.capability!r} is forbidden by the intent",
                        node.node_id)
                for scope in (*node.write_scope, *node.external_scope):
                    if any(scope == pattern or fnmatchcase(scope, pattern)
                           or scopes_overlap((scope,), (pattern,))
                           for pattern in graph.intent.forbidden_paths):
                        add("blocking", "intent.path",
                            f"scope {scope!r} is forbidden by the intent", node.node_id)
                        break
        if graph.access_mode == "danger-full-access":
            add("warning", "access.danger",
                "danger-full-access requires explicit human authorization of the outer paths")
        if graph.planned_verification:
            for gate in graph.gates:
                base = "review.l2" if gate in {"review.l2.light", "review.l2.full"} else gate
                if base not in gate_nodes:
                    # A gate the plan explicitly requests must have a covering node.
                    # Kernel-selected adaptive gates are added after the diff is known,
                    # so they never appear here and never create an unsatisfiable run.
                    add("blocking", "gate.unbound",
                        f"required verification {gate!r} has no usable covering node")
            tests = [*gate_nodes.get("test", ()), *gate_nodes.get("sim", ())]
            if not graph.adaptive_verification and tests and not any(all(verifier.node_id in affected_subgraph(graph, test.node_id)
                                     for test in tests)
                                 for verifier in gate_nodes.get("accept", ())):
                add("blocking", "accept.unbound",
                    'A final verify node with role "megatronus" and capability "accept" must depend '
                    "on the test/simulation checks and the remaining acceptance evidence")
        return {"approved": not blocking, "blocking": blocking, "findings": findings}

    def _adaptive_gates(self, risk: Risk) -> set[str]:
        """Select native software checks from the detected profile, risk, and governance tier."""
        if risk == Risk.DOCUMENT:
            return set()
        cfg = self._project_config()
        try:
            gates = set(PROFILE_TOOLS[detect_profile(self.project)])
        except CheckRejected:
            gates = {"test"}
        if (self.project / "sim.resc").is_file() and (self.project / "sim.expect").is_file():
            if risk >= Risk.FIRMWARE:
                gates.add("sim")
        if risk >= Risk.FIRMWARE:
            gates.update({"review.l2.full", "accept"})
        elif risk >= Risk.INTERFACE:
            if cfg.is_strict:
                gates.update({"review.l2.full", "accept"})
            elif cfg.is_standard:
                gates.add("review.l2.light")
        return gates

    def _record_verification_scope(self, run_id: str, current: Snapshot) -> None:
        """Aggregate the net verification scope across nodes in the current revision."""
        events = self.events(run_id)
        last_revision = max((index for index, event in enumerate(events)
                             if event["type"] == "plan.revised"), default=-1)
        rev_events = events[last_revision + 1:]
        latest_by_node: dict[str, dict] = {}
        original: dict[str, FileState] = {}
        owners: dict[str, str] = {}
        external: dict[str, tuple[str, int]] = {}
        started_by_node: dict[str, dict] = {}
        for event in rev_events:
            node_id = event.get("node_id")
            if event["type"] == "dispatch.started" and node_id:
                started_by_node[node_id] = event
            elif event["type"] == "gate.required" and node_id:
                latest_by_node[node_id] = event

        max_risk = Risk.DOCUMENT
        merged_paths: set[str] = set()
        merged_node_ids: set[str] = set()
        merged_code_nodes: set[str] = set()
        total_lines = 0
        has_worktree_node = any(
            started_by_node.get(nid, {}).get("worktree_path")
            for nid in latest_by_node
        )

        for node_id, event in latest_by_node.items():
            paths = event.get("changed_paths", ())
            node_risk_name = str(event.get("risk") or "document").lower()
            node_risk = getattr(Risk, node_risk_name.upper(), Risk.DOCUMENT)
            if _RISK_ORDER.get(node_risk.name.lower(), 0) > _RISK_ORDER.get(max_risk.name.lower(), 0):
                max_risk = node_risk
            merged_paths.update(paths)
            if paths:
                merged_node_ids.add(node_id)
                if any(Path(p).suffix not in {".md", ".txt"} for p in paths):
                    merged_code_nodes.add(node_id)
            total_lines += int(event.get("changed_lines") or 0)
            if not started_by_node.get(node_id, {}).get("worktree_path"):
                first_paths = [path for path in paths if not Path(path).is_absolute() and path not in owners]
                if first_paths:
                    call_id = event.get("call_id") or started_by_node[node_id]["call_id"]
                    snap_path = self._snapshot_path(run_id, call_id)
                    if snap_path.is_file():
                        baseline = _decode(snap_path.read_bytes())
                        original.update({path: baseline.entries[path] for path in first_paths if path in baseline.entries})
                for path in paths:
                    if Path(path).is_absolute():
                        external[path] = (node_id, int(event.get("changed_lines") or 0))
                    else:
                        owners[path] = node_id

        cfg = self._project_config()
        if has_worktree_node:
            facts = diff_facts(Snapshot({}), Snapshot({}), code_roots=cfg.code_roots, test_roots=cfg.test_roots)
            risk = max_risk
            out_paths = sorted(merged_paths)
            out_lines = total_lines
            node_ids = merged_node_ids
            code_nodes = merged_code_nodes
        else:
            facts = diff_facts(Snapshot(original), Snapshot({
                path: current.entries[path] for path in owners if path in current.entries
            }), code_roots=cfg.code_roots, test_roots=cfg.test_roots)
            risk, _ = risk_floor(facts)
            if _RISK_ORDER.get(max_risk.name.lower(), 0) > _RISK_ORDER.get(risk.name.lower(), 0):
                risk = max_risk
            if not facts.paths and external and all(Path(path).suffix in {".md", ".txt"} for path in external):
                risk = max(risk, Risk.DOCUMENT)
            if external and (any(Path(path).suffix not in {".md", ".txt"} for path in external)
                             or facts.changed_lines + sum(lines for _, lines in external.values()) > 200):
                risk = max(risk, Risk.INTERFACE)
            if not facts.paths and not external and not merged_paths:
                risk = Risk.DOCUMENT
            node_ids = {owners[path] for path in facts.paths} | merged_node_ids
            node_ids.update(node_id for node_id, _ in external.values())
            code_nodes = ({owners[path] for path in facts.paths if not path.endswith(".md")}
                          | merged_code_nodes)
            code_nodes.update(node_id for path, (node_id, _) in external.items()
                              if Path(path).suffix not in {".md", ".txt"})
            out_paths = sorted(set(facts.paths) | set(external) | merged_paths)
            out_lines = facts.changed_lines + sum(lines for _, lines in external.values())

        self._append(run_id, "verification.scope", risk=risk.name.lower(),
                     changed_paths=out_paths, modules=list(facts.modules),
                     changed_lines=out_lines,
                     node_ids=sorted(node_ids), code_nodes=sorted(code_nodes or node_ids),
                     gates=sorted(self._adaptive_gates(risk)))

    def review_plan(self, run_id: str, *, reviewer: str = "prima") -> dict:
        """Record prima's review of the current plan revision before dispatch."""
        graph = self._graph(run_id)
        review = self._plan_review(graph, host=self._host(run_id))
        plan_path = self._dir(run_id) / "plan.json"
        digest = _hash(plan_path.read_bytes())
        self._append(run_id, "plan.reviewed", reviewer=reviewer,
                     plan_revision=graph.revision, plan_sha256=digest,
                     approved=review["approved"], findings=review["findings"])
        state = self.state(run_id)
        return {**review, "run_id": run_id, "plan_revision": graph.revision,
                "plan_sha256": digest, "state": state}

    def state(self, run_id: str) -> dict:
        run_id = self._canonical_run_id(run_id)
        cfg = self._project_config()
        graph = self._graph(run_id)
        events = self.events(run_id)
        status = {node_id: "pending" for node_id in graph.nodes}
        child = {}
        starts = {}
        active_calls = {}
        invalidated = {}
        for index, event in enumerate(events):
            node_id = event.get("node_id")
            if event["type"] == "plan.revised":
                for affected in event["invalidated_nodes"]:
                    invalidated[affected] = index
                    if affected in status:
                        status[affected] = "pending"
            elif event["type"] == "dispatch.started" and node_id in status:
                status[node_id] = "running"
                starts[event["call_id"]] = node_id
                active_calls[event["call_id"]] = {"node_id": node_id, "call_id": event["call_id"],
                                                  "child_session_id": None}
            elif event["type"] == "dispatch.bound" and event.get("call_id"):
                if event["call_id"] in starts:
                    if event.get("child_session_id"):
                        child.setdefault(starts[event["call_id"]], event.get("child_session_id"))
                        if event["call_id"] in active_calls and not active_calls[event["call_id"]].get("child_session_id"):
                            active_calls[event["call_id"]]["child_session_id"] = event.get("child_session_id")
            elif event["type"] == "dispatch.returned" and event.get("call_id"):
                if event["call_id"] in starts:
                    child[starts[event["call_id"]]] = event.get("child_session_id")
                    if event["call_id"] in active_calls:
                        active_calls[event["call_id"]]["child_session_id"] = event.get("child_session_id")
            elif event["type"].startswith("node.") and node_id in status:
                status[node_id] = "pending" if event["type"] == "node.retry" else event["type"].split(".", 1)[1]
                if event["type"] != "node.retry":
                    for call_id, entry in list(active_calls.items()):
                        if entry["node_id"] == node_id:
                            del active_calls[call_id]
        current_events = [event for index, event in enumerate(events)
                          if index > invalidated.get(event.get("node_id"), -1)]
        settled = any(event["type"] == "run.completed" for event in events)
        required_gates = set(graph.gates)
        inline_targets: dict[str, set[str]] = {}
        verification_scope = next((event for event in reversed(events)
                                   if event["type"] == "verification.scope"), None)
        if graph.planned_verification:
            required_gates.add("scope_guard")
            required_gates.update(node.check_target or node.capability for node in graph.nodes.values()
                                  if node.kind in {"verify", "review"})
        else:
            for event in events:
                if event["type"] == "gate.required":
                    required_gates.update(event["gates"])
        valid_targets = available_check_targets(self.project)
        merges_ready: dict[str, dict] = {}
        preserved_branches: list[dict] = []
        for event in current_events:
            etype = event["type"]
            nid = event.get("node_id")
            if etype == "worktree.mr_ready" and nid:
                merges_ready[nid] = {
                    "node_id": nid,
                    "call_id": event.get("call_id"),
                    "branch": event.get("branch"),
                    "base_branch": event.get("base_branch"),
                    "base_sha": event.get("base_sha"),
                    "commit_sha": event.get("commit_sha"),
                    "worktree_path": event.get("worktree_path"),
                    "changed_paths": event.get("changed_paths", []),
                    "diff_stat": event.get("diff_stat", ""),
                }
            elif etype in {"worktree.merged", "worktree.merge_conflict"} and nid:
                merges_ready.pop(nid, None)
            elif etype == "worktree.branch_preserved" and nid:
                merges_ready.pop(nid, None)
                preserved_branches.append({
                    "node_id": nid,
                    "branch": event.get("branch"),
                    "commit_sha": event.get("commit_sha"),
                    "changed_paths": event.get("changed_paths", []),
                })
        pending_merges = list(merges_ready.values())
        if graph.adaptive_verification:
            for node in graph.nodes.values():
                if node.kind == "task" and status[node.node_id] == "completed":
                    inline_targets[node.node_id] = set(node.verifiers) & valid_targets.keys()
            scopes = ([(verification_scope["code_nodes"], verification_scope["gates"])]
                      if verification_scope is not None else
                      [([event["node_id"]], event["gates"]) for event in events
                       if event["type"] == "gate.required"])
            for producers, scope_gates in scopes:
                gates = set(scope_gates)
                required_gates.update(gates)
                for node_id in producers:
                    if node_id not in inline_targets:
                        continue
                    independent = {graph.nodes[dep].check_target
                                   for dep in affected_subgraph(graph, node_id)
                                   if graph.nodes[dep].kind == "verify"}
                    inline_targets[node_id].update((gates & valid_targets.keys()) - independent)
            for targets in inline_targets.values():
                required_gates.update(targets)
        passed_gates = set()
        passed_gate_nodes: dict[str, set[str]] = {}
        verified_inputs = {}
        if "completed" in status.values():
            passed_gates.add("scope_guard")
        current_digest = self._workspace_digest() if any(
            event["type"] == "gate.check" and "inputs_sha256" not in event
            for event in events) else None
        input_digests: dict[str, str] = {}
        checks = {(event.get("node_id"), event["gate"]): event for event in current_events
                  if event["type"] == "gate.check"}
        pending_checks = []
        for node_id, targets in inline_targets.items():
            for target in sorted(targets):
                if graph.intent and valid_targets[target][0] in graph.intent.forbidden_capabilities:
                    pending_checks.append({"node_id": node_id, "target": target, "status": "blocked",
                                           "diagnostic": "The intent forbids this check capability.",
                                           "can_retry": False})
                    continue
                if merges_ready:
                    pending_checks.append({"node_id": node_id, "target": target,
                                           "status": "waiting_for_merge",
                                           "pending_merges": sorted(merges_ready), "can_retry": False})
                    continue
                if target == "test":
                    test_authors = [dependent for dependent in affected_subgraph(graph, node_id)
                                    if dependent != node_id and status[dependent] != "completed"
                                    and graph.nodes[dependent].kind == "task"
                                    and graph.nodes[dependent].capability == "test.write"
                                    and graph.nodes[dependent].write_scope]
                    if test_authors:
                        pending_checks.append({"node_id": node_id, "target": target,
                                               "status": "waiting_for_tests",
                                               "test_authors": test_authors, "can_retry": False})
                        continue
                    pending_writers = [
                        other.node_id for other in graph.nodes.values()
                        if other.node_id != node_id
                        and status[other.node_id] in {"pending", "running"}
                        and other.kind == "task"
                        and other.write_scope
                        and (other.capability.startswith("code.") or other.capability == "test.write")
                        and sum(event["type"] == "dispatch.started" and event.get("node_id") == other.node_id
                                for event in current_events) < other.budget["max_attempts"]
                    ]
                    if pending_writers:
                        pending_checks.append({"node_id": node_id, "target": target,
                                               "status": "waiting_for_writers",
                                               "pending_writers": pending_writers, "can_retry": False})
                        continue
                latest = checks.get((node_id, target))
                if latest is None or not latest.get("inline"):
                    pending_checks.append({"node_id": node_id, "target": target,
                                           "status": "pending", "can_retry": False})
                    continue
                if not settled and target not in input_digests:
                    input_digests[target] = self._check_inputs_digest(target)
                digest = input_digests.get(target, latest["inputs_sha256"])
                if latest["inputs_sha256"] != digest:
                    pending_checks.append({"node_id": node_id, "target": target,
                                           "status": "pending", "can_retry": False})
                elif latest["status"] != "pass":
                    attempts = sum(event["type"] == "gate.check" and event.get("inline")
                                   and event.get("node_id") == node_id and event["gate"] == target
                                   and event["inputs_sha256"] == digest for event in current_events)
                    pending_checks.append({"node_id": node_id, "target": target,
                                           "status": latest["status"], "diagnostic": latest["diagnostic"],
                                           "can_retry": latest["status"] == "stale" and
                                           attempts < graph.nodes[node_id].budget["max_attempts"]})
        for (node_id, gate), event in checks.items():
            if event["status"] != "pass":
                continue
            if graph.planned_verification:
                if event.get("inline"):
                    if gate not in inline_targets.get(node_id, ()):
                        continue
                elif node_id not in graph.nodes or graph.nodes[node_id].check_target != gate:
                    continue
            if "inputs_sha256" in event:
                target = event.get("input_target")
                if target not in valid_targets:
                    continue
                if not settled and target not in input_digests:
                    input_digests[target] = self._check_inputs_digest(target)
                valid = settled or event["inputs_sha256"] == input_digests[target]
            else:
                valid = settled or event.get("workspace_sha256") == current_digest
            if valid:
                passed_gates.add(event["gate"])
                if "inputs_sha256" in event:
                    verified_inputs[gate] = event["inputs_sha256"]
                if isinstance(node_id, str) and node_id:
                    passed_gate_nodes.setdefault(event["gate"], set()).add(node_id)
        full_review_required = graph.adaptive_verification and "review.l2.full" in required_gates
        if full_review_required:
            required_gates.discard("review.l2")
        scope_producers = {node_id for node_id in (verification_scope["node_ids"] if verification_scope else ())
                           if node_id in graph.nodes}
        ancestors = {node_id: set() for node_id in graph.nodes}
        if full_review_required:
            for producer in graph.nodes:
                for consumer in affected_subgraph(graph, producer):
                    if consumer != producer:
                        ancestors[consumer].add(producer)
        full_review_nodes = {node.node_id for node in graph.nodes.values()
                             if node.kind == "review" and node.capability == "review.l2"
                             and scope_producers <= ancestors[node.node_id]}
        if graph.planned_verification:
            completed_events = {event["node_id"]: event for event in current_events
                                if event["type"] == "node.completed"}
            for node in graph.nodes.values():
                if status[node.node_id] != "completed":
                    continue
                stale = (not settled and node.kind == "verify" and node.check_target
                         and node.node_id not in passed_gate_nodes.get(node.check_target, ()))
                if graph.adaptive_verification and not settled and (
                        node.capability == "accept" or node.kind == "review"):
                    if "test" not in input_digests:
                        input_digests["test"] = self._check_inputs_digest("test")
                    evidence = completed_events.get(node.node_id, {})
                    stale = (evidence.get("review_inputs_sha256") != input_digests["test"] or
                             full_review_required and node.capability == "accept"
                             and not full_review_nodes & ancestors[node.node_id]
                             or any(verified_inputs.get(target) != digest for target, digest in
                                    evidence.get("acceptance_inputs", {}).items()))
                if stale:
                    for dependent in affected_subgraph(graph, node.node_id):
                        if status[dependent] == "completed":
                            status[dependent] = "stale"
            for node in graph.nodes.values():
                if status[node.node_id] != "completed":
                    continue
                if node.capability == "accept":
                    passed_gates.add("accept")
                elif node.kind == "review":
                    passed_gates.add(node.capability)
                    if node.capability == "review.l2":
                        passed_gates.update(required_gates & {"review.l2.light"})
                        if not full_review_required or node.node_id in full_review_nodes:
                            passed_gates.update(required_gates & {"review.l2.full"})
        for node_id, value in status.items():
            graph.nodes[node_id].status = value
        passed_gates.difference_update(item["target"] for item in pending_checks)
        pending_gates = sorted(required_gates - passed_gates)
        intent_coverage = coverage(graph.intent, graph.nodes, status, current_events, passed_gates,
                                   passed_gate_nodes)
        intent_blockers = [f"{item['id']}: {item['reason']}" for item in intent_coverage
                           if not item["satisfied"]]
        intent_ok = not intent_blockers
        active_ids = tuple(entry["node_id"] for entry in active_calls.values())
        active_writers = any(graph.nodes[node_id].write_scope or graph.nodes[node_id].external_scope
                             for node_id in active_ids)
        eligible = {node.node_id for node in graph.nodes.values()
                    if (node.kind != "verify" or not (
                        active_writers if graph.adaptive_verification else active_calls))
                    and sum(event["type"] == "dispatch.started" and event.get("node_id") == node.node_id
                            for event in current_events) < node.budget["max_attempts"]}
        if pending_checks:
            waiting = set()
            for item in pending_checks:
                node_id = item["node_id"]
                unblocked = (*item.get("test_authors", ()), *item.get("pending_writers", ()))
                waiting.update(dependent for dependent in affected_subgraph(graph, node_id)
                               if dependent != node_id and not any(
                                   target_id in affected_subgraph(graph, dependent) for target_id in unblocked))
            eligible.difference_update(waiting)
        if graph.adaptive_verification:
            for node in graph.nodes.values():
                if node.capability == "accept" and (set(pending_gates) - {"accept"}
                        or full_review_required and not full_review_nodes & ancestors[node.node_id]):
                    eligible.discard(node.node_id)
                if full_review_required and node.kind == "review" and node.capability == "review.l2":
                    if active_writers or node.node_id not in full_review_nodes:
                        eligible.discard(node.node_id)
        repair_feedback = {}
        rejected_calls = {event.get("call_id") for event in events
                          if event["type"] == "review.rejected"}
        for event in current_events:
            if event["type"] in {"node.failed", "node.blocked"} and event.get("node_id"):
                if event.get("call_id") in rejected_calls:
                    continue
                repair_feedback[event["node_id"]] = event.get("diagnostic") or event.get("reason")
            elif event["type"] == "review.rejected" and event.get("affected_node_id"):
                repair_feedback[event["affected_node_id"]] = (
                    event.get("diagnostic") or event.get("reason"))
        # Feedback is actionable only while the node still needs a retry.
        repair_feedback = {node_id: value for node_id, value in repair_feedback.items()
                           if status.get(node_id) != "completed"}
        if pending_merges:
            for mr_node_id in merges_ready:
                for dependent in affected_subgraph(graph, mr_node_id):
                    if dependent != mr_node_id:
                        eligible.discard(dependent)
            for node in graph.nodes.values():
                if node.kind in {"verify", "review"}:
                    eligible.discard(node.node_id)
        external_stops = {event["node_id"]: {
            "target": event["target"], "outcome": event["type"].removeprefix("external.write."),
            "detail": event.get("detail"),
        } for event in events if event["type"] in {
            "external.write.denied", "external.write.blocked_by_host", "external.write.unverified"
        }}
        denied_nodes: dict[str, dict] = {}
        for event in current_events:
            if event["type"] == "grant.denied":
                dnid = event.get("node_id") or "*"
                denied_nodes[dnid] = {
                    "request_id": event.get("request_id"),
                    "kind": event.get("grant_kind"),
                    "reason": event.get("reason", ""),
                }
            elif event["type"] == "grant.granted":
                gnid = event.get("node_id") or "*"
                gkind = event.get("grant_kind")
                existing = denied_nodes.get(gnid)
                if existing and existing.get("kind") in {None, gkind}:
                    denied_nodes.pop(gnid, None)
        run_cancelled = any(event["type"] == "run.cancelled" for event in events)
        created = next((event for event in events if event["type"] == "plan.created"), {})
        run_dir = self._dir(run_id)
        metadata = {}
        if (run_dir / "run.json").is_file() and not (run_dir / "run.json").is_symlink():
            try:
                metadata = json.loads((run_dir / "run.json").read_text())
            except (OSError, ValueError):
                metadata = {}
        require_approval = bool(metadata.get("require_approval"))
        plan_approved = (not require_approval or any(
            event["type"] == "plan.approved" and event.get("plan_revision") == graph.revision
            for event in events))
        awaiting_approval = require_approval and not plan_approved
        if external_stops or denied_nodes or run_cancelled or awaiting_approval:
            eligible.clear()
        writer_cap = 4 if (is_git_repo(self.project) and has_parallel_writers(graph)) else 2
        ready = [node.node_id for node in dispatchable(graph, active_ids,
                                                       max_writers=writer_cap, eligible=eligible)]
        completions = {event["node_id"]: event for event in current_events
                       if event["type"] == "node.completed"}
        last_revision = max((index for index, event in enumerate(events)
                             if event["type"] == "plan.revised"), default=-1)
        rev_events = events[last_revision + 1:]
        latest_gate_status: dict[tuple[str | None, str], dict] = {}
        for event in rev_events:
            if event["type"] == "gate.check":
                latest_gate_status[(event.get("node_id"), event["gate"])] = event
        feedback = []
        for event in rev_events:
            etype = event["type"]
            if etype == "review.rejected":
                aff = event.get("affected_node_id")
                if aff and status.get(aff) in {"pending", "running", "stale"}:
                    continue
                feedback.append(event)
            elif etype in {"loop2.escalated", "worktree.merge_conflict"}:
                feedback.append(event)
            elif etype == "acceptance.checked" and not event["passed"]:
                feedback.append(event)
            elif etype == "gate.check" and event["status"] in {"fail", "unavailable", "stale"}:
                if latest_gate_status.get((event.get("node_id"), event["gate"])) is event:
                    feedback.append(event)
        if graph.planned_verification and not graph.adaptive_verification and feedback:
            ready = []
        nodes = [{"node_id": node.node_id, "status": status[node.node_id],
                  "card": self._card(node), "role": node.role, "kind": node.kind,
                  "objective": node.objective, "capability": node.capability,
                  "acceptance": list(node.acceptance), "depends_on": list(node.depends_on),
                  **({"check_target": node.check_target} if node.check_target else {}),
                  "write_scope": list(node.write_scope),
                  "external_scope": self._external_paths(node),
                  **({"artifacts": {str(self.project / path): sha for path, sha in
                                    completions[node.node_id].get("artifacts", {}).items()},
                      "outcome": completions[node.node_id].get("outcome", "completed")}
                     if status[node.node_id] == "completed" and node.node_id in completions else {})}
                 for node in graph.nodes.values()]
        active = next(iter(active_calls.values()), None)
        computed_status = ("cancelled" if run_cancelled else
                           "running" if active else
                           "completed" if all(v == "completed" for v in status.values())
                           and not pending_gates and intent_ok and not pending_merges else
                           "awaiting_approval" if awaiting_approval else
                           "ready" if ready else "blocked")
        if metadata.get("superseded_by") and computed_status not in {"completed", "cancelled"}:
            computed_status = "superseded"
        result = {"run_id": run_id, "status": computed_status,
                  "plan_revision": graph.revision, "nodes": nodes, "ready_nodes": ready,
                  "required_gates": sorted(required_gates), "passed_gates": sorted(passed_gates),
                  "pending_gates": pending_gates,
                  "pending_merges": pending_merges,
                  "preserved_branches": preserved_branches,
                  "repair_feedback": repair_feedback, "replan_feedback": feedback,
                  "planned_verification": graph.planned_verification,
                  "external_stops": external_stops,
                  "denied_nodes": denied_nodes,
                  "awaiting_approval": awaiting_approval,
                  "cancelled": run_cancelled,
                  "intent": graph.intent.to_dict() if graph.intent is not None else None,
                  "intent_coverage": intent_coverage,
                  "intent_blockers": intent_blockers,
                  "grants": self.grants(run_id),
                  "active_grants": self.active_grants(run_id),
                  "parent_run_id": metadata.get("parent_run_id"),
                  "superseded_by": metadata.get("superseded_by"),
                  "supersede_reason": metadata.get("supersede_reason"),
                  "change_reason": metadata.get("change_reason"),
                  "request_class": created.get("request_class"),
                  "template_id": created.get("template_id"),
                  "child_session_id": active["child_session_id"] if active else None,
                  "active_dispatches": list(active_calls.values()),
                  "access_mode": graph.access_mode,
                  "governance_mode": cfg.governance_mode,
                  "host": self._host(run_id),
                  "evidence_level": metadata.get("evidence_level", "kernel-receipt"),
                  "title": metadata.get("title") or created.get("title"),
                  "slug": metadata.get("slug") or created.get("slug"),
                  "run_dir": str(run_dir),
                  "event_seq": len(events), "events_path": str(run_dir / "events.jsonl")}
        interruption = next((event for event in reversed(events) if event["type"] == "run.interrupted"), None)
        if interruption:
            result["last_interruption"] = interruption
        if graph.adaptive_verification:
            completed_event = next((event for event in events
                                    if event["type"] == "run.completed"), {})
            result.update({"adaptive_verification": True, "pending_checks": pending_checks,
                           "plan_path": str(run_dir / "plan.md"),
                           "verification_scope": verification_scope,
                           "verified_inputs": completed_event.get("verified_inputs") or
                           {gate: verified_inputs[gate] for gate in sorted(passed_gates & verified_inputs.keys())}})
        plan_path = run_dir / "plan.json"
        plan_sha = _hash(plan_path.read_bytes()) if plan_path.is_file() else ""
        reviews = [event for event in events if event["type"] == "plan.reviewed"]
        current_review = next((event for event in reversed(reviews)
                               if event.get("plan_revision") == graph.revision
                               and event.get("plan_sha256") == plan_sha), None)
        review = None if current_review is None else {
            "reviewer": current_review.get("reviewer"),
            "plan_revision": current_review.get("plan_revision"),
            "approved": bool(current_review.get("approved")),
            "findings": current_review.get("findings", []),
        }
        review_current = bool(current_review and current_review.get("approved"))
        if graph.planned_verification and not review_current:
            ready.clear()
            if result["status"] != "running":
                result["status"] = "blocked"
        if graph.planned_verification:
            result["planning_context"] = {
                "goal": graph.intent.goal if graph.intent else created.get("request"),
                "tools": self.planning_tools(),
                "diffs": [{key: event[key] for key in (
                    "node_id", "risk", "changed_paths", "changed_lines", "diff", "gates")
                    if key in event} for event in current_events if event["type"] == "gate.required"][-8:],
                "receipts": [event for event in completions.values()
                             if status.get(event["node_id"]) == "completed"],
                "checks": [*checks.values(), *[event for event in current_events
                                               if event["type"] == "diagnostic.check"]][-12:],
            }
        result.update({
            "review_required": False,
            "review": review,
            "review_current": review_current,
            "plan_sha256": plan_sha,
            "handoff": {
                "run_id": run_id,
                "plan_revision": graph.revision,
                "next_agent": "prima",
                "ready_nodes": ready,
                "ready_cards": [self._card(graph.nodes[node_id]) for node_id in ready],
                "access_mode": graph.access_mode,
                "required_gates": sorted(required_gates),
                "review_required": False,
                "review_current": review_current,
            },
        })
        if len(nodes) == 1 and (review_current or not graph.planned_verification):
            single_status = nodes[0]["status"]
            if run_cancelled:
                single_status = "cancelled"
            elif awaiting_approval and not active:
                single_status = "awaiting_approval"
            elif metadata.get("superseded_by") and single_status != "completed":
                single_status = "superseded"
            elif single_status == "running":
                pass
            elif single_status not in {"failed", "cancelled"}:
                single_status = ("ready" if ready else "blocked"
                                 if (pending_gates or intent_blockers or pending_merges) else single_status)
            result.update({"node_id": nodes[0]["node_id"], "card": nodes[0]["card"],
                           "write_scope": nodes[0]["write_scope"],
                           "status": single_status})
        if result["status"] in {"completed", "superseded", "cancelled"}:
            next_actions = []
        elif awaiting_approval and not active_calls:
            next_actions = [{"tool": "cy_ask",
                             "reason": "wait for human approval of the plan before dispatching"}]
        elif active_calls:
            next_actions = ([{"tool": "subagent", "reason": "dispatch independent ready nodes",
                              "node_ids": ready}] if ready and graph.adaptive_verification else [])
            next_actions.append({"tool": "cy_state", "reason": "wait for active dispatch",
                                 "arguments": {"wait": True}})
        elif denied_nodes and not ready:
            next_actions = [{"reason": "report the human grant denial without retrying",
                             "denied_nodes": denied_nodes}]
        elif external_stops and not ready:
            next_actions = [{"reason": "report the external write outcome without retrying",
                             "external_stops": external_stops}]
        elif pending_merges and not ready and not any(
                item["type"] == "loop2.escalated" for item in feedback):
            next_actions = [{"tool": "cy_worktree_merge",
                             "reason": "approve or decline merge request for verified worktree branch",
                             "pending_merges": pending_merges}]
        elif feedback and (not ready or graph.planned_verification and not graph.adaptive_verification) and not any(
                item["status"] == "pending" for item in pending_checks):
            failed = [{"node_id": item["node_id"], "target": item["target"], "status": item["status"]}
                      for item in pending_checks
                      if item["status"] not in {"pass", "pending", "waiting_for_tests", "waiting_for_writers", "waiting_for_merge"}]
            next_actions = [{"tool": "subagent", "agent": "thirteenth", "reason": "replan the same run",
                             "run_id": run_id, "plan_revision": graph.revision,
                             **({"failed_checks": failed} if failed else {})}]
        elif not review_current and graph.planned_verification:
            next_actions = [{"tool": "subagent", "agent": "thirteenth",
                             "reason": "plan validation is missing for this revision"}]
        elif ready:
            next_actions = [{"tool": "subagent", "reason": "dispatch ready native nodes",
                             "node_ids": ready}]
            if pending_merges:
                next_actions.append({"tool": "cy_worktree_merge",
                                     "reason": "approve or decline merge request for verified worktree branch",
                                     "pending_merges": pending_merges})
        else:
            next_actions = []
            if any(item["status"] == "pending" for item in pending_checks):
                next_actions.append({"tool": "cy_state", "reason": "run pending fixed checks",
                                     "arguments": {"wait": True}})
            if pending_gates and not graph.planned_verification:
                next_actions.append({"tool": "cy_check", "reason": "verify pending gates",
                                     "gates": [gate for gate in pending_gates if gate in valid_targets]})
            if (intent_blockers or pending_gates) and not next_actions:
                next_actions.append({"tool": "subagent", "agent": "thirteenth",
                                     "reason": "repair unmet evidence in the same run",
                                     "run_id": run_id, "plan_revision": graph.revision,
                                     **({"review_producers": sorted(scope_producers),
                                         "review_nodes": sorted(full_review_nodes)}
                                        if full_review_required else {})})
            if not next_actions:
                if any(item["status"] == "cancelled" for item in nodes):
                    next_actions.append({"reason": "report cancelled dispatch without retrying"})
                else:
                    next_actions.append({"tool": "subagent", "agent": "thirteenth",
                                         "reason": "run has no dispatchable nodes"})
        if graph.adaptive_verification and result["status"] not in {"completed", "superseded", "running"}:
            # A failed check is repaired by revising its producer; the kernel re-runs
            # the check once the inputs change. Re-running identical inputs is only
            # worth suggesting when the inputs moved during the check (stale).
            if any(item["can_retry"] and item["status"] == "stale" for item in pending_checks):
                next_actions.append({"tool": "cy_state",
                                     "reason": "the inputs moved during a fixed check; re-run it",
                                     "arguments": {"wait": True, "retry_checks": True}})
        result["next_actions"] = next_actions
        if result["status"] == "completed":
            for ms in list_milestones(self.project):
                for stage in ms.get("stages", []):
                    if stage.get("run_id") == run_id and stage["checkpoint"]["status"] == "ready_for_approval":
                        result["milestone_checkpoint"] = ms.get("next_checkpoint") or {
                            "milestone_id": ms["milestone_id"],
                            "stage_id": stage["stage_id"],
                            "tag": stage["checkpoint"]["tag"],
                            "requires_approval": "vcs.write",
                        }
                        break
        return result

    @staticmethod
    def _publish_plan(state: dict) -> dict:
        """Refresh the human-readable projection at each settlement or revision."""
        if not state.get("adaptive_verification"):
            return state

        def plain(text: object) -> str:
            value = " ".join(str(text).split())
            return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        def excerpt(text: object, limit: int = 240) -> str:
            """Keep the tail of a tool diagnostic, flattened to one line."""
            value = plain(text)
            return value if len(value) <= limit else "…" + value[-limit + 1:]

        goal = (state.get("intent") or {}).get("goal")
        title = state.get("title") or goal or state["run_id"]
        lines = [f"# {plain(title)}", "",
                 f"Run `{state['run_id']}` · revision {state['plan_revision']} · {state['status']}"]
        if goal and goal != title:
            lines += ["", plain(goal)]
        lines += ["", "## Tasks", ""]
        for node in state["nodes"]:
            line = (f"- **{plain(node['node_id'])}** · {node['role']} · {node['status']}"
                    f" · {plain(node['objective'])}")
            if node["depends_on"]:
                line += " · depends on " + ", ".join(map(plain, node["depends_on"]))
            lines.append(line)
        lines += ["", "## Verification", "",
                  "- Passed · " + (", ".join(map(plain, state["passed_gates"])) or "none"),
                  "- Outstanding · " + (", ".join(map(plain, state["pending_gates"])) or "none")]
        if scope := state.get("verification_scope"):
            lines.append(f"- Actual diff · {scope['risk']} · {len(scope['changed_paths'])} paths"
                         f" · {scope['changed_lines']} changed lines")
        if interruption := state.get("last_interruption"):
            lines.append(f"- Last interruption · {plain(interruption['stage'])}"
                         f" · {excerpt(interruption['reason'])}")
        if state.get("verified_inputs"):
            lines.append("- Verified inputs · " + ", ".join(
                f"{plain(gate)} {digest[:12]}"
                for gate, digest in sorted(state["verified_inputs"].items())))
        receipts = {(check.get("node_id"), check.get("gate")): check["receipt"]
                    for check in (state.get("planning_context") or {}).get("checks", [])
                    if check.get("receipt")}
        shown = set()
        for check in state["pending_checks"]:
            key = (check["node_id"], check["target"])
            shown.add(key)
            detail = excerpt(check.get("diagnostic") or "")
            receipt = receipts.get(key)
            line = f"- {plain(check['node_id'])} · {check['target']} · {check['status']}"
            if receipt:
                line += f" · exit {receipt['exit']} · SHA-256 {receipt['sha256'][:12]}"
            lines.append(line + (f" · {detail}" if detail else ""))
        for (node_id, gate), receipt in receipts.items():
            if (node_id, gate) in shown:
                continue
            lines.append(f"- {plain(node_id)} · {gate} · exit {receipt['exit']}"
                         f" · SHA-256 {receipt['sha256'][:12]}")
        findings = (state.get("review") or {}).get("findings", [])
        if findings:
            lines += ["", "## Plan findings", ""]
            lines.extend(f"- {finding['severity']} · {plain(finding['code'])} · {plain(finding['message'])}"
                         for finding in findings)
        if state["next_actions"]:
            lines += ["", "## Next actions", ""]
            lines.extend(f"- {plain(action['reason'])}" for action in state["next_actions"])
        lines += ["", f"Facts: `{state['events_path']}`"]
        target = Path(state["plan_path"])
        draft = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                             prefix=".plan-", delete=False) as handle:
                draft = Path(handle.name)
                handle.write("\n".join(lines) + "\n")
            draft.replace(target)
        except OSError as exc:
            state["plan_projection_error"] = str(exc)
        finally:
            if draft is not None:
                draft.unlink(missing_ok=True)
        return state

    def published_state(self, run_id: str) -> dict:
        """Read the run state and refresh its human-readable projection."""
        return self._publish_plan(self.state(run_id))

    @_serialized
    def record_interruption(self, run_id: str, session_id: str | None, stage: str,
                            reason: str, event_id: str | None = None) -> dict:
        if stage not in {"model", "planning", "wait"} or not reason.strip():
            raise HostBridgeError("invalid interruption")
        state = self.state(run_id)
        if state["status"] in {"completed", "superseded"}:
            return state
        events = self.events(run_id)
        if event_id and any(event["type"] == "run.interrupted"
                            and event.get("event_id") == event_id for event in events):
            return state
        active = next((entry for entry in state["active_dispatches"]
                       if entry["child_session_id"] == session_id), None)
        self._append(run_id, "run.interrupted", session_id=session_id,
                     plan_revision=state["plan_revision"], stage=stage, reason=reason[:500],
                     event_id=event_id, call_id=active["call_id"] if active else None,
                     active_dispatches=state["active_dispatches"], ready_nodes=state["ready_nodes"],
                     pending_checks=state.get("pending_checks", []))
        return self._publish_plan(self.state(run_id))

    @_serialized
    def ask(self, run_id: str, question: str,
            answers: list[str] | None = None, approved: bool = False,
            source: str | None = None) -> dict:
        if not isinstance(question, str) or not question.strip():
            raise HostBridgeError("question is required")
        if answers is not None:
            if not isinstance(answers, list) or any(not isinstance(item, str) for item in answers):
                raise HostBridgeError("answers must be a string list")
        # An unanswered question must not invalidate an active dispatch.  A
        # question the user already answered or approved through the host
        # permission flow is a completed fact and may be recorded at any time.
        current = self.state(run_id)
        if answers is None and not approved and current["status"] == "running":
            raise HostBridgeError("cannot request human input during an active dispatch")
        self._append(run_id, "human.requested", question=question.strip())
        resolved_source = source or ("dsh.approval" if self._host(run_id) == "dsh" else "opencode.permission")
        if answers is not None:
            self._append(run_id, "human.answered", question=question.strip(),
                         answers=list(answers), source=source or "opencode.question")
        if approved:
            self._append(run_id, "approval.granted", question=question.strip(),
                         source=resolved_source)
            if current.get("awaiting_approval"):
                self._append(run_id, "plan.approved",
                             plan_revision=current["plan_revision"],
                             approver="human", via=resolved_source)
        return self.state(run_id)

    @_serialized
    def approve_plan(self, run_id: str, approver: str = "human",
                     via: str = "host") -> dict:
        if approver != "human":
            raise HostBridgeError("only a human approval may approve a plan")
        current = self.state(run_id)
        if current["status"] in {"completed", "superseded", "cancelled"}:
            raise HostBridgeError(f"cannot approve run in status {current['status']}")
        self._append(run_id, "plan.approved",
                     plan_revision=current["plan_revision"],
                     approver=approver, via=via)
        return self._publish_plan(self.state(run_id))

    @_serialized
    def recover_dispatch(self, run_id: str, call_id: str | None = None,
                         reason: str = "recovered orphaned dispatch") -> dict:
        """Close orphaned dispatch.started calls and clean up any leaked worktrees."""
        run_id = self._canonical_run_id(run_id)
        current = self.state(run_id)
        events = self.events(run_id)
        starts_by_call = {event.get("call_id"): event for event in events
                          if event["type"] == "dispatch.started" and event.get("call_id")}
        targets = [entry for entry in current.get("active_dispatches", [])
                   if call_id is None or entry.get("call_id") == call_id]
        if call_id is not None and not targets:
            raise HostBridgeError("no active dispatch for call_id")
        for entry in targets:
            cid = entry.get("call_id")
            started = starts_by_call.get(cid, {})
            wt_path = started.get("worktree_path")
            if wt_path:
                remove_worktree(self.project, Path(wt_path),
                                branch=started.get("worktree_branch"), delete_branch=True)
            if cid:
                self._snapshot_path(run_id, cid).unlink(missing_ok=True)
                self._append(run_id, "node.cancelled",
                             node_id=entry.get("node_id"), call_id=cid,
                             reason=(reason or "recovered orphaned dispatch")[:500],
                             recovered=True)
        self._maybe_complete(run_id)
        return self._publish_plan(self.state(run_id))

    @_serialized
    def cancel_run(self, run_id: str, reason: str = "") -> dict:
        current = self.state(run_id)
        if current["status"] in {"completed", "superseded", "cancelled"}:
            return current
        events = self.events(run_id)
        starts_by_call = {event.get("call_id"): event for event in events
                          if event["type"] == "dispatch.started" and event.get("call_id")}
        for active in current.get("active_dispatches", []):
            cid = active.get("call_id")
            started = starts_by_call.get(cid, {})
            wt_path = started.get("worktree_path")
            if wt_path:
                remove_worktree(self.project, Path(wt_path),
                                branch=started.get("worktree_branch"), delete_branch=True)
            if cid:
                self._snapshot_path(run_id, cid).unlink(missing_ok=True)
                self._append(run_id, "node.cancelled",
                             node_id=active.get("node_id"), call_id=cid,
                             reason=(reason or "cancelled by human")[:500])
        self._append(run_id, "run.cancelled",
                     reason=(reason or "cancelled by human")[:500])
        return self._publish_plan(self.state(run_id))

    def template_hints(self, request_class: str | None) -> list[dict]:
        if not isinstance(request_class, str) or not request_class:
            return []
        try:
            templates = [template for template in list_templates(self.project)
                         if template["request_class"] == request_class]
        except TemplateRejected:
            return []
        return [{"template_id": template["template_id"],
                 "node_count": len(template["nodes"]),
                 "dispatch_count": template["metrics"]["dispatch_count"],
                 "human_interventions": template["metrics"]["human_interventions"],
                 "source_run_id": template["source_run_id"]} for template in templates]

    def templates(self) -> dict:
        try:
            items = [{"template_id": template["template_id"],
                      "request_class": template["request_class"],
                      "node_count": len(template["nodes"]),
                      "dispatch_count": template["metrics"]["dispatch_count"],
                      "human_interventions": template["metrics"]["human_interventions"],
                      "source_run_id": template["source_run_id"],
                      "created_utc": template["created_utc"]}
                     for template in list_templates(self.project)]
        except TemplateRejected:
            items = []
        return {"templates": items, "summary": template_summary(self.project)}

    def metrics(self, run_id: str | None = None) -> dict:
        if run_id is not None:
            try:
                return {"run": run_metrics(self._dir(run_id))}
            except MetricsError as exc:
                raise HostBridgeError(str(exc)) from exc
        runs = collect(self.project)
        summary = summarize(runs)
        templates = template_summary(self.project)
        return {"runs": runs, "summary": summary, "templates": templates,
                "panel": render_panel(runs, summary, templates)}

    def list_runs(self) -> dict:
        """Discover persisted runs without relying on an OpenCode session key."""
        items = []
        if not self.runs.is_dir() or self.runs.is_symlink():
            return {"runs": items}
        for directory in self.runs.iterdir():
            metadata = directory / "run.json"
            if directory.is_symlink() or not directory.is_dir() or \
                    metadata.is_symlink() or not metadata.is_file():
                continue
            try:
                record = json.loads(metadata.read_text())
                run_id = record["run_id"]
                state = self.state(run_id)
                events = self.events(run_id)
            except (OSError, ValueError, KeyError, TypeError, HostBridgeError):
                continue
            items.append({
                "run_id": run_id,
                "slug": record.get("slug"),
                "title": state.get("title"),
                "status": state["status"],
                "updated_utc": events[-1].get("utc") if events else record.get("created_utc"),
                "ready_nodes": state["ready_nodes"],
                "next_actions": state.get("next_actions", []),
                **({"last_interruption": state["last_interruption"]} if "last_interruption" in state else {}),
                "superseded_by": state.get("superseded_by"),
            })
        items.sort(key=lambda item: (item["updated_utc"] or "", item["run_id"]), reverse=True)
        return {"runs": items}

    def _maybe_complete(self, run_id: str) -> None:
        """Record completion once, then distill an advisory template."""
        state = self.state(run_id)
        if state["status"] == "superseded":
            return
        if state["status"] != "completed":
            blockers = state.get("intent_blockers") or []
            if blockers and all(item["status"] == "completed" for item in state["nodes"]):
                events = self.events(run_id)
                if not any(event["type"] == "intent.unmet" and event.get("blockers") == blockers
                           for event in events):
                    self._append(run_id, "intent.unmet", blockers=blockers,
                                 plan_revision=state["plan_revision"])
            return
        events = self.events(run_id)
        if any(event["type"] == "run.completed" for event in events):
            return
        # Record the exact inputs the run completed against. Later workspace
        # changes are not the run's verdict, but they must stay observable.
        verified_inputs = state.get("verified_inputs")
        self._append(run_id, "run.completed", node_count=len(state["nodes"]),
                     dispatch_count=sum(event["type"] == "dispatch.started" for event in events),
                     human_interventions=sum(event["type"] in {"human.requested", "approval.granted", "external.write.requested"}
                                             for event in events),
                     **({"verified_inputs": verified_inputs} if verified_inputs else {}))
        graph = self._graph(run_id)
        created = next((event for event in events if event["type"] == "plan.created"), {})
        request_class = created.get("request_class") or request_class_of(graph.nodes.values())
        completed = {event["node_id"] for event in events if event["type"] == "node.completed"}
        try:
            template = distill_template(graph, events,
                                        completed_node_ids=completed,
                                        request_class=request_class, run_id=run_id,
                                        request=created.get("request") or "")
            path = save_template(self.project, template)
        except (TemplateRejected, OSError) as exc:
            self._append(run_id, "template.distill_failed", reason=str(exc))
            self._sync_milestones_for_run(run_id, state)
            return
        self._append(run_id, "template.distilled", template_id=template["template_id"],
                     request_class=request_class, path=str(path))
        self._sync_milestones_for_run(run_id, state)

    def _sync_milestones_for_run(self, run_id: str, state: dict) -> None:
        try:
            milestones = list_milestones(self.project)
        except MilestoneError:
            return
        for ms in milestones:
            if any(stage.get("run_id") == run_id for stage in ms.get("stages", [])):
                synced = sync_milestone(self.project, ms["milestone_id"], {run_id: state})
                if synced.get("next_checkpoint"):
                    self._append(run_id, "milestone.stage_completed",
                                 milestone_id=ms["milestone_id"],
                                 checkpoint=synced["next_checkpoint"])

    def milestone(self, action: str, **kwargs: Any) -> dict:
        """Manage lightweight multi-run milestones and vector-prime Git checkpoints."""
        try:
            if action == "create":
                return create_milestone(
                    self.project, kwargs["milestone_id"], kwargs["title"],
                    kwargs["stages"], goal=kwargs.get("goal", ""),
                )
            if action == "list":
                return {"milestones": list_milestones(self.project)}
            if action == "attach_run":
                run_id = kwargs["run_id"]
                self._dir(run_id)
                return attach_stage_run(self.project, kwargs["milestone_id"], kwargs["stage_id"], run_id)
            if action in {"status", "prepare_checkpoint"}:
                ms = load_milestone(self.project, kwargs["milestone_id"])
                run_states = {}
                for stage in ms.get("stages", []):
                    rid = stage.get("run_id")
                    if rid:
                        try:
                            run_states[rid] = self.state(rid)
                        except HostBridgeError:
                            continue
                synced = sync_milestone(self.project, kwargs["milestone_id"], run_states)
                if action == "prepare_checkpoint":
                    stage_id = kwargs.get("stage_id")
                    cp = synced.get("next_checkpoint")
                    if stage_id:
                        stage = next((item for item in synced["stages"] if item["stage_id"] == stage_id), None)
                        if stage is None:
                            raise MilestoneError(f"unknown stage_id {stage_id!r}")
                        if stage["status"] != "completed":
                            raise MilestoneError(f"stage {stage_id!r} has not completed acceptance")
                        from .milestones import checkpoint_node_spec
                        cp = {
                            "milestone_id": synced["milestone_id"],
                            "stage_id": stage_id,
                            "tag": stage["checkpoint"]["tag"],
                            "requires_approval": "vcs.write",
                            "node_spec": checkpoint_node_spec(
                                synced["milestone_id"], stage_id, stage["title"], stage["checkpoint"]["tag"],
                            ),
                        }
                    if not cp:
                        raise MilestoneError("no completed milestone stage awaiting checkpoint")
                    return {"milestone": synced, "checkpoint": cp}
                return synced
            if action == "record_checkpoint":
                return record_stage_checkpoint(
                    self.project, kwargs["milestone_id"], kwargs["stage_id"],
                    status=kwargs["status"], commit_sha=kwargs.get("commit_sha"),
                    tag=kwargs.get("tag"), checkpoint_run_id=kwargs.get("checkpoint_run_id"),
                )
            raise MilestoneError(f"unknown milestone action: {action!r}")
        except (MilestoneError, KeyError, TypeError) as exc:
            raise HostBridgeError(str(exc)) from exc

    @_serialized
    def plan_op(self, run_id: str, operation: dict, *, planner_session_id: str | None = None) -> dict:
        graph = self._graph(run_id)
        state = self.state(run_id)
        if state["active_dispatches"]:
            raise HostBridgeError("cannot replan during active dispatch")
        if state["status"] in {"completed", "superseded"}:
            raise HostBridgeError("terminal run cannot be replanned")
        old_graph = PlanGraph.from_dict(graph.to_dict())
        for item in state["nodes"]:
            graph.nodes[item["node_id"]].status = item["status"]
        prior = len(graph.events)
        try:
            graph.apply_op(operation)
            if graph.revision == old_graph.revision:
                return state
            if graph.planned_verification:
                self._validate_revision_scope(old_graph, graph)
            review = self._plan_review(graph, host=self._host(run_id))
            if not review["approved"]:
                raise PlanValidationError(review["blocking"])
        except (GraphRejected, HostBridgeError) as exc:
            self._append(run_id, "plan.op.rejected", op_id=operation.get("op_id"), reason=str(exc))
            if isinstance(exc, HostBridgeError):
                raise
            raise HostBridgeError(str(exc)) from exc
        for node in graph.nodes.values():
            node.status = "pending"
        affected = self._revision_invalidations(old_graph, graph, operation, state)
        if operation["op"] == "revise" and not graph.adaptive_verification:
            failed_checks = {event["node_id"] for event in state["replan_feedback"]
                             if event["type"] == "gate.check" and event.get("node_id")}
            if failed_checks - set(affected):
                raise HostBridgeError("revision needs to invalidate failed checks: "
                                      + ", ".join(sorted(failed_checks - set(affected))))
        if set(affected) & state["external_stops"].keys():
            raise HostBridgeError("revision cannot retry or replace a denied external write")
        if operation["op"] == "revise" and not affected and graph.gates == old_graph.gates:
            raise HostBridgeError("revision has no changes or invalidated nodes")
        plan_path = self._dir(run_id) / "plan.json"
        plan_data = json.dumps(graph.to_dict(), ensure_ascii=False).encode()
        temporary = plan_path.with_suffix(".tmp")
        temporary.write_bytes(plan_data)
        temporary.replace(plan_path)
        for event in graph.events[prior:]:
            self._append(run_id, event["type"], **{k: v for k, v in event.items() if k != "type"})
        if operation.get("op") == "retry_node":
            self._append(run_id, "node.retry", node_id=operation["node_id"])
        if graph.planned_verification:
            self._append(run_id, "plan.revised", plan_revision=graph.revision,
                         previous_revision=old_graph.revision, plan_sha256=_hash(plan_data),
                         reason=operation.get("reason") or operation["op"],
                         planner_session_id=planner_session_id, invalidated_nodes=affected,
                         reused_nodes=[item["node_id"] for item in state["nodes"]
                                       if item["status"] == "completed" and item["node_id"] not in affected],
                         feedback=state["replan_feedback"])
        self._append(run_id, "plan.reviewed", reviewer="kernel", plan_revision=graph.revision,
                     plan_sha256=_hash(plan_data), approved=True, findings=review["findings"])
        self._maybe_complete(run_id)
        return self._publish_plan(self.state(run_id))

    @staticmethod
    def _validate_revision_scope(old: PlanGraph, new: PlanGraph) -> None:
        """Stay inside the run's authorized paths and keep external writes on their original node."""
        scopes = tuple(scope for node in old.nodes.values() for scope in node.write_scope)
        for node in new.nodes.values():
            previous = old.nodes.get(node.node_id)
            if any(scope not in scopes and not _scope_allowed(scope, scopes) for scope in node.write_scope):
                raise HostBridgeError(f"{node.node_id}: revision exceeds the run's write scope")
            if node.external_scope and (previous is None or node.external_scope != previous.external_scope):
                raise HostBridgeError(f"{node.node_id}: revision cannot expand or move external scope")
        if not set(old.gates) <= set(new.gates):
            raise HostBridgeError("revision cannot remove a required gate")

    @staticmethod
    def _revision_invalidations(old: PlanGraph, new: PlanGraph, operation: dict, state: dict) -> list[str]:
        changed = {node_id for node_id in old.nodes.keys() | new.nodes.keys()
                   if old.nodes.get(node_id) != new.nodes.get(node_id)}
        changed.update(item["node_id"] for item in state["nodes"] if item["status"] == "stale")
        for item in state["nodes"]:
            for target, sha in item.get("artifacts", {}).items():
                path = Path(target)
                if not path.is_file() or path.is_symlink() or _hash(path.read_bytes()) != sha:
                    changed.add(item["node_id"])
        for graph in (old, new):
            for node_id in tuple(changed & graph.nodes.keys()):
                changed.update(affected_subgraph(graph, node_id))
        retries = set(operation.get("retry_nodes", ()))
        if any(item["node_id"] in retries - changed and item["status"] == "completed"
               for item in state["nodes"]):
            raise HostBridgeError("revision cannot retry an unaffected completed node")
        for node_id in retries:
            changed.update(affected_subgraph(new, node_id))
        return sorted(changed)

    def _snapshot_path(self, run_id: str, call_id: str) -> Path:
        if not isinstance(call_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", call_id):
            raise HostBridgeError("invalid host tool call ID")
        return self._dir(run_id) / f"snapshot-{call_id}.json"

    def _token(self, run_id: str, call_id: str) -> str:
        directory = self._dir(run_id)
        started = next((event for event in self.events(run_id)
                        if event["type"] == "dispatch.started" and event.get("call_id") == call_id), None)
        if started is None:
            raise HostBridgeError("no matching dispatch")
        return _hash(self._snapshot_path(run_id, call_id).read_bytes() + b"\0" +
                     json.dumps(started, sort_keys=True).encode() + b"\0" +
                     (directory / "plan.json").read_bytes())

    def _verify_token(self, run_id: str, call_id: str, token: str) -> None:
        if not isinstance(token, str) or self._token(run_id, call_id) != token:
            raise HostBridgeError("dispatch snapshot or plan changed")

    def _should_use_worktree(self, graph: PlanGraph, node: PlanNode) -> bool:
        if graph.access_mode != "workspace-write" or not node.write_scope or node.external_scope:
            return False
        cfg = self._project_config()
        if cfg.worktree_isolation == "off" or not is_git_repo(self.project):
            return False
        if cfg.worktree_isolation == "always":
            return True
        return has_parallel_writers(graph)

    @_serialized
    def before(self, run_id: str, node_id: str, role: str, card: str, call_id: str,
               active_token: str | None = None) -> dict:
        graph = self._graph(run_id)
        require_isolated_workspace(self.project, graph.access_mode)
        node = graph.nodes.get(node_id)
        reason = None
        state = self.state(run_id)
        all_events = self.events(run_id)
        use_worktree = node is not None and self._should_use_worktree(graph, node)
        started_by_call = {event.get("call_id"): event for event in all_events
                           if event["type"] == "dispatch.started" and event.get("call_id")}
        def _is_writer_node(candidate: PlanNode) -> bool:
            return bool(
                candidate.write_scope
                or candidate.external_scope
                or (graph.access_mode == "danger-full-access" and candidate.kind == "task")
            )

        is_writer = node is not None and _is_writer_node(node)
        if state.get("cancelled"):
            reason = "run has been cancelled"
        elif state.get("awaiting_approval"):
            reason = "plan is awaiting human approval"
        elif node_id in state.get("denied_nodes", {}) or "*" in state.get("denied_nodes", {}):
            reason = "grant was denied by human"
        elif node is None or node_id not in state["ready_nodes"]:
            reason = "node is not ready"
        elif node_id in state["external_stops"]:
            reason = "the external write is blocked by a recorded host decision"
        elif role != node.role or card != self._card(node):
            reason = "node, role, capability, or write_scope differs from plan"
        elif not isinstance(call_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", call_id):
            reason = "host tool call ID is required"
        elif any(event.get("call_id") == call_id for event in all_events):
            reason = "host tool call ID already used"
        elif is_writer and not use_worktree and any(
                _is_writer_node(graph.nodes[entry["node_id"]])
                and not started_by_call.get(entry["call_id"], {}).get("worktree_path")
                and not any(event["type"] == "dispatch.bound" and event.get("call_id") == entry["call_id"]
                            for event in all_events)
                for entry in state["active_dispatches"]):
            return {"rejected": True, "deferred": "writer_binding",
                    "reason": "active writer has no host permission binding"}
        if reason:
            self._append(run_id, "plan.op.rejected", node_id=node_id, reason=reason)
            if state["active_dispatches"]:
                return {"rejected": True, "reason": reason, "token": active_token}
            raise HostBridgeError(reason)
        missing: list[str] = []
        matched: list[dict] = []
        for kind in node.requires:
            if (kind == "external.write" and node.external_scope
                    and self._host(run_id) == "opencode"):
                # A scoped native write obtains its own exact-file host decision.
                continue
            grant = self.check_grant(run_id, node.node_id, kind, {})
            if grant is None and kind == "write.expand":
                paths = list(node.external_scope or node.write_scope)
                if paths:
                    grant = self.check_grant(run_id, node.node_id, kind, {"paths": paths})
                if grant is None:
                    grant = next((
                        item for item in self.active_grants(run_id)
                        if item.get("node_id") == node.node_id
                        and item.get("kind") == "write.expand"
                        and set(item.get("scope") or {}) <= {"paths"}
                    ), None)
            if grant is None:
                missing.append(kind)
            else:
                matched.append(grant)
        if missing:
            self._append(run_id, "grant.required", node_id=node.node_id,
                         kinds=missing, call_id=call_id)
            return {"rejected": True, "node_id": node.node_id,
                    "reason": "grant required: " + ", ".join(missing),
                    "needs_grant": missing}
        worktree_info = None
        target_workspace = self.project
        if use_worktree:
            slug = state.get("slug") or "run"
            try:
                worktree_info = create_worktree(self.project, run_id, slug, node_id)
                target_workspace = worktree_info.worktree_path
            except WorktreeError as exc:
                raise HostBridgeError(f"failed to create worktree: {exc}") from exc
        guard = ScopeGuard(target_workspace, node.write_scope, access_mode=graph.access_mode,
                           host_manages_state=True)
        baseline = guard.snapshot()
        try:
            guard.assert_safe_before_dispatch(baseline)
        except Exception:
            if worktree_info is not None:
                remove_worktree(self.project, worktree_info.worktree_path,
                                branch=worktree_info.branch, delete_branch=True)
            raise
        # This consumption is recorded before dispatch.started. That order is
        # what lets the grant cover later same-kind calls in this dispatch only.
        for grant in matched:
            self.consume_grant(run_id, grant["grant_id"], node.node_id, call_id)
        directory = self._dir(run_id)
        self._snapshot_path(run_id, call_id).write_bytes(_encode(baseline))
        wt_fields = ({
            "worktree_path": str(worktree_info.worktree_path),
            "worktree_branch": worktree_info.branch,
            "worktree_base_branch": worktree_info.base_branch,
            "worktree_base_sha": worktree_info.base_sha,
        } if worktree_info is not None else {})
        self._append(run_id, "dispatch.started", node_id=node_id, role=role,
                     capability=node.capability, write_scope=list(node.write_scope),
                     external_scope=self._external_paths(node),
                     access_mode=graph.access_mode, call_id=call_id, plan_revision=graph.revision,
                     **wt_fields)
        return {"status": "running", "token": self._token(run_id, call_id),
                "node_id": node_id, "write_scope": list(node.write_scope),
                "kind": node.kind, "check_target": node.check_target,
                "planned_verification": graph.planned_verification,
                "external_scope": self._external_paths(node),
                "requires": list(node.requires),
                "access_mode": graph.access_mode,
                **({"worktree_path": str(worktree_info.worktree_path),
                    "worktree_branch": worktree_info.branch} if worktree_info is not None else {})}

    def bind(self, run_id: str, call_id: str, token: str,
             child_session_id: str, write_scope: list[str],
             external_scope: list[str] | None = None) -> dict:
        """Record a host-verified child session permission binding."""
        self._verify_token(run_id, call_id, token)
        events = self.events(run_id)
        start = next((event for event in events if event["type"] == "dispatch.started"
                      and event.get("call_id") == call_id), None)
        returned = next((event for event in events if event["type"] == "dispatch.returned"
                         and event.get("call_id") == call_id), None)
        is_dsh_prebind = (self._host(run_id) == "dsh" and returned is None
                          and isinstance(child_session_id, str) and bool(child_session_id))
        if not start or (not is_dsh_prebind and (not returned or returned.get("child_session_id") != child_session_id)):
            raise HostBridgeError("child session does not match dispatch")
        node = self._graph(run_id).nodes[start["node_id"]]
        if write_scope != list(node.write_scope):
            raise HostBridgeError("child permission scope differs from plan")
        if external_scope is not None and list(external_scope) != self._external_paths(node):
            raise HostBridgeError("child external scope differs from plan")
        prior = next((event for event in events if event["type"] == "dispatch.bound"
                      and event.get("call_id") == call_id), None)
        if prior:
            if prior.get("child_session_id") != child_session_id:
                raise HostBridgeError("dispatch already bound to another child")
            return self.state(run_id)
        self._append(run_id, "dispatch.bound", call_id=call_id,
                     node_id=node.node_id, child_session_id=child_session_id,
                     write_scope=write_scope,
                     external_scope=self._external_paths(node))
        return self.state(run_id)

    def permission(self, run_id: str, call_id: str, request_id: str,
                   action: str, resources: list[str],
                   reply: str | None = None, granted: bool = False) -> dict:
        """Record one host permission request or reply for a dispatch.

        The OpenCode plugin calls this from its permission hook. A write to a
        declared external path is accepted by ``finish`` only when the host
        gate actually ran for it, so a silent bypass fails the node.
        """
        if not isinstance(request_id, str) or not request_id:
            raise HostBridgeError("request_id is required")
        if not isinstance(action, str) or not action:
            raise HostBridgeError("action is required")
        if not isinstance(resources, list) or not resources or any(
                not isinstance(item, str) or not item for item in resources):
            raise HostBridgeError("resources must be a nonempty string list")
        if reply is not None and reply not in {"once", "always", "reject"}:
            raise HostBridgeError("reply must be once, always, or reject")
        events = self.events(run_id)
        start = next((event for event in events if event["type"] == "dispatch.started"
                      and event.get("call_id") == call_id), None)
        if start is None:
            raise HostBridgeError("no dispatch for call_id")
        if granted:
            if any(event["type"] == "permission.granted"
                   and event.get("call_id") == call_id
                   and event.get("action") == action
                   and event.get("resources") == list(resources)
                   for event in events):
                return self.state(run_id)
            self._append(run_id, "permission.granted", call_id=call_id,
                         node_id=start["node_id"], request_id=request_id,
                         action=action, resources=list(resources),
                         source="opencode.permission")
        elif reply is None:
            if any(event["type"] == "permission.requested"
                   and event.get("call_id") == call_id
                   and event.get("action") == action
                   and event.get("resources") == list(resources)
                   for event in events):
                return self.state(run_id)
            self._append(run_id, "permission.requested", call_id=call_id,
                         node_id=start["node_id"], request_id=request_id,
                         action=action, resources=list(resources),
                         source="opencode.permission")
        else:
            if any(event["type"] == "permission.resolved"
                   and event.get("call_id") == call_id
                   and event.get("request_id") == request_id
                   and event.get("reply") == reply
                   for event in events):
                return self.state(run_id)
            self._append(run_id, "permission.resolved", call_id=call_id,
                         node_id=start["node_id"], request_id=request_id,
                         action=action, resources=list(resources), reply=reply,
                         source="opencode.permission")
        return self.state(run_id)

    @_serialized
    def external_write(self, run_id: str, call_id: str, tool_call_id: str, target: str,
                       content_sha256: str, outcome: str, detail: str | None = None,
                       changed_lines: int | None = None) -> dict:
        """Record the exact-file approval and the native write it authorizes."""
        if outcome not in {"inspect", "requested", "approved", "denied",
                           "blocked_by_host", "applied", "unverified"}:
            raise HostBridgeError("invalid external write outcome")
        if not isinstance(tool_call_id, str) or not tool_call_id:
            raise HostBridgeError("native write tool call ID is required")
        if not isinstance(content_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", content_sha256):
            raise HostBridgeError("invalid external write content hash")
        if changed_lines is not None and (type(changed_lines) is not int or changed_lines < 0):
            raise HostBridgeError("invalid external write diff count")
        events = self.events(run_id)
        bound = next((event for event in events if event["type"] == "dispatch.bound"
                      and event["call_id"] == call_id), None)
        if (self._host(run_id) != "opencode" or not bound
                or bound.get("external_scope") != [target]):
            raise HostBridgeError("native write does not match the bound external file")
        node = self._graph(run_id).nodes[bound["node_id"]]
        if node.expected_content_sha256 and content_sha256 != node.expected_content_sha256:
            raise HostBridgeError("native write content differs from the planned file contents")
        previous = [(event["type"].removeprefix("external.write."), event)
                    for event in events if event["type"].startswith("external.write.")
                    and event.get("target") == target]
        own = [decision for decision, event in previous
               if event["call_id"] == call_id and event["tool_call_id"] == tool_call_id
               and event["content_sha256"] == content_sha256]
        if outcome in {"inspect", "requested"}:
            has_current_receipt = bool(previous)
            ancestor = run_id
            seen = {run_id}
            while not previous:
                metadata = json.loads((self._dir(ancestor) / "run.json").read_text())
                ancestor = metadata.get("supersedes_run_id")
                if not ancestor or ancestor in seen:
                    break
                seen.add(ancestor)
                previous.extend((event["type"].removeprefix("external.write."), event)
                                for event in self.events(ancestor)
                                if event["type"].startswith("external.write.")
                                and event.get("target") == target
                                and event.get("content_sha256") == content_sha256)
            if previous:
                decision, source = previous[-1]
                if not has_current_receipt and decision in {"denied", "blocked_by_host", "unverified"}:
                    self._append(run_id, "external.write." + decision, node_id=bound["node_id"],
                                 call_id=call_id, tool_call_id=tool_call_id, target=target,
                                 content_sha256=content_sha256,
                                 detail=source.get("detail") or "decision from a prior run",
                                 source="opencode")
                return {"outcome": {"requested": "approval_pending",
                                    "approved": "operation_outcome_unknown"}.get(decision, decision)}
            if outcome == "inspect":
                return {"outcome": "available"}
        elif outcome in own:
            return {"outcome": outcome}
        elif (outcome in {"approved", "denied"} and own != ["requested"]
              or outcome in {"applied", "unverified"} and own != ["requested", "approved"]
              or outcome == "blocked_by_host" and own not in ([], ["requested"])):
            raise HostBridgeError("external write receipt is out of order")
        self._append(run_id, "external.write." + outcome, node_id=bound["node_id"],
                     call_id=call_id, tool_call_id=tool_call_id, target=target,
                     content_sha256=content_sha256, detail=detail, source="opencode",
                     changed_lines=changed_lines)
        return {"outcome": outcome}

    def review_reject(self, run_id: str, call_id: str, token: str,
                      child_session_id: str, affected_node_id: str,
                      diagnostic: str) -> dict:
        """Record a negative L2 finding from the bound native reviewer."""
        self._verify_token(run_id, call_id, token)
        if not isinstance(diagnostic, str) or not diagnostic.strip():
            raise HostBridgeError("L2 rejection requires a diagnostic")
        graph = self._graph(run_id)
        starts = [event for event in self.events(run_id)
                  if event["type"] == "dispatch.started" and event.get("call_id") == call_id]
        bound = [event for event in self.events(run_id)
                 if event["type"] == "dispatch.bound" and event.get("call_id") == call_id
                 and event.get("child_session_id") == child_session_id]
        if len(starts) != 1 or len(bound) != 1:
            raise HostBridgeError("L2 review has no bound native child")
        reviewer = graph.nodes[starts[0]["node_id"]]
        if reviewer.kind != "review" or reviewer.capability != "review.l2":
            raise HostBridgeError("only an L2 review node can reject")
        if affected_node_id not in reviewer.depends_on:
            raise HostBridgeError("rejected producer must be a direct review dependency")
        if any(event["type"] == "review.rejected" and event.get("call_id") == call_id
               for event in self.events(run_id)):
            raise HostBridgeError("review call already rejected")
        state = self.state(run_id)
        producer = next(item for item in state["nodes"] if item["node_id"] == affected_node_id)
        if producer["status"] != "completed":
            raise HostBridgeError("rejected producer has not completed")
        self._append(run_id, "review.rejected", node_id=reviewer.node_id,
                     call_id=call_id, child_session_id=child_session_id,
                     affected_node_id=affected_node_id, diagnostic=diagnostic.strip(),
                     source="host")
        return self.state(run_id)

    @_serialized
    def after(self, run_id: str, call_id: str, token: str, child_session_id: str | None,
              tool_status: str, duration_ms: int, output_sha256: str | None = None) -> dict:
        self._verify_token(run_id, call_id, token)
        started = next((event for event in reversed(self.events(run_id))
                        if event["type"] == "dispatch.started" and event.get("call_id") == call_id), None)
        if not started or started["call_id"] != call_id or any(
                event["type"] == "dispatch.returned" and event.get("call_id") == call_id
                for event in self.events(run_id)):
            raise HostBridgeError("no matching active dispatch")
        if tool_status not in {"completed", "error", "cancelled"} or type(duration_ms) is not int or duration_ms < 0:
            raise HostBridgeError("invalid host tool result")
        bound_event = next((event for event in reversed(self.events(run_id))
                            if event["type"] == "dispatch.bound" and event.get("call_id") == call_id), None)
        if tool_status == "completed" and (not isinstance(child_session_id, str) or not child_session_id):
            raise HostBridgeError("native subagent session ID is required")
        if tool_status == "completed" and bound_event and bound_event.get("child_session_id") != child_session_id:
            raise HostBridgeError("child session does not match dispatch")
        self._append(run_id, "dispatch.returned", call_id=call_id,
                     child_session_id=child_session_id, tool_status=tool_status,
                     duration_ms=duration_ms, output_sha256=output_sha256 or _hash(b""))
        if tool_status in {"error", "cancelled"}:
            return self.finish(run_id, token, child_session_id, call_id=call_id)
        return {"status": "running", "token": token,
                "child_session_id": child_session_id, "call_id": call_id}

    def _collect_scope_artifacts(self, paths: list[str], *,
                                 max_files: int = 5000) -> dict[str, str]:
        """Hash declared files, or files under a declared directory scope."""
        artifacts: dict[str, str] = {}
        for target in paths:
            path = Path(target)
            if path.is_symlink():
                continue
            if path.is_file():
                artifacts[str(path)] = _hash(path.read_bytes())
                continue
            if not path.is_dir():
                continue
            for child in sorted(path.rglob("*")):
                if len(artifacts) >= max_files:
                    break
                if child.is_symlink() or not child.is_file():
                    continue
                if ".cybertron" in child.parts and "runs" in child.parts:
                    continue
                artifacts[str(child)] = _hash(child.read_bytes())
        return artifacts

    @_serialized
    def finish(self, run_id: str, token: str, child_session_id: str | None,
               *, call_id: str | None = None, child_error: bool = False) -> dict:
        state = self.state(run_id)
        if call_id is None:
            matches = [entry for entry in state["active_dispatches"]
                       if entry["child_session_id"] == child_session_id]
            if len(matches) != 1:
                raise HostBridgeError("ambiguous or missing returned subagent")
            call_id = matches[0]["call_id"]
        self._verify_token(run_id, call_id, token)
        all_events = self.events(run_id)
        returned = next((event for event in reversed(all_events)
                         if event["type"] == "dispatch.returned" and event.get("call_id") == call_id), None)
        if returned is None or returned["child_session_id"] != child_session_id:
            raise HostBridgeError("subagent has not returned")
        if any(event["type"] in _DISPATCH_END_EVENTS and event.get("call_id") == call_id
               for event in all_events):
            return state
        if not any(entry["call_id"] == call_id for entry in state["active_dispatches"]):
            raise HostBridgeError("no matching returned subagent")
        started = next(event for event in reversed(all_events)
                       if event["type"] == "dispatch.started" and event["call_id"] == call_id)
        graph = self._graph(run_id)
        node = graph.nodes[started["node_id"]]
        interrupted = next((event for event in reversed(all_events)
                            if event["type"] == "run.interrupted" and event["stage"] == "model"
                            and event.get("call_id") == call_id), None)
        start_index = next(index for index, event in enumerate(all_events)
                           if event["type"] == "dispatch.started" and event.get("call_id") == call_id)
        worktree_path = started.get("worktree_path")
        worktree_branch = started.get("worktree_branch")
        concurrent_writers = any(
            peer.node_id != node.node_id and peer.write_scope
            and _peer_was_concurrent(all_events, peer.node_id, start_index)
            for peer in graph.nodes.values())
        if not worktree_path and node.write_scope and concurrent_writers and not any(
                event["type"] == "dispatch.bound" and event.get("call_id") == call_id
                for event in all_events):
            raise HostBridgeError("concurrent writer lacks host permission binding")
        # The host owns all run ledgers and learned templates in the project.
        # Other sessions may create them while this dispatch is active.
        allow_vcs_state = (
            node.capability == "vcs.checkpoint"
            and any(event["type"] == "grant.used" and event.get("node_id") == node.node_id
                    and event.get("grant_kind") == "vcs.write" for event in all_events)
        )
        target_workspace = Path(worktree_path) if worktree_path else self.project
        guard = ScopeGuard(target_workspace, node.write_scope, access_mode=graph.access_mode,
                           host_manages_state=True, allow_vcs_state=allow_vcs_state)
        baseline = guard.project_snapshot(_decode(self._snapshot_path(run_id, call_id).read_bytes()))
        current = guard.snapshot()
        # A concurrent peer has its own node scope and a host-bound narrow
        # session permission. Exclude that peer's writes only while its active
        # window overlaps this dispatch; a peer that finished earlier cannot
        # mask an out-of-scope write here.
        if not worktree_path:
            for peer in graph.nodes.values():
                if peer.node_id == node.node_id or not peer.write_scope:
                    continue
                if not _peer_was_concurrent(all_events, peer.node_id, start_index):
                    continue
                peer_guard = ScopeGuard(self.project, peer.write_scope, access_mode=graph.access_mode)
                for rel, value in current.entries.items():
                    if peer_guard._allowed(rel, is_dir=value.kind == "directory"):
                        baseline.entries[rel] = value
                for rel in list(baseline.entries):
                    if rel not in current.entries and peer_guard._allowed(
                            rel, is_dir=baseline.entries[rel].kind == "directory"):
                        del baseline.entries[rel]
        report = guard.verify_and_rollback(baseline)
        if report.rejected_paths:
            self._append(run_id, "plan.op.rejected", node_id=node.node_id,
                         reason="write_scope violation", paths=list(report.rejected_paths))
        current_after = guard.snapshot()
        artifacts = {path: value.sha256 for path, value in current_after.entries.items()
                     if path in report.changed_paths and path not in report.rejected_paths and value.kind == "file"}
        if graph.adaptive_verification and node.write_scope and not node.external_scope and not node.requires:
            previous = next((event for event in reversed(all_events)
                             if event["type"] in _DISPATCH_END_EVENTS
                             and event.get("node_id") == node.node_id), {})
            if previous.get("interrupted") and not previous["rejected_paths"]:
                artifacts.update({path: sha for path, sha in previous["artifacts"].items()
                                  if guard._allowed(path, is_dir=False)
                                  and (file := current_after.entries.get(path))
                                  and file.kind == "file" and file.sha256 == sha})
        if graph.access_mode == "danger-full-access":
            # Full access does not snapshot the workspace. Hash the declared
            # artifacts directly so a completed child still has real evidence.
            # A write_scope may name a directory (for example a temp tree).
            declared = [str(resolve_scope(scope, self.project))
                        for scope in node.write_scope]
            artifacts.update(self._collect_scope_artifacts(declared))
        external_artifacts: dict[str, str] = {}
        unapproved_external: list[str] = []
        external_failure = None
        external_write = None
        host = self._host(run_id)
        if node.external_scope:
            # Outside the project there is no baseline to diff or roll back.
            # Evidence is the artifact hash plus proof that the host gate ran.
            approved = {resource for event in all_events
                        if (event["type"] == "permission.granted" or
                            (event["type"] == "permission.resolved" and
                             event.get("reply") in {"once", "always"}))
                        and event.get("call_id") == call_id
                        for resource in (event.get("resources") or ())}
            scoped_writes = [event for event in all_events
                             if event["type"].startswith("external.write.")
                             and event.get("call_id") == call_id]
            if scoped_writes:
                latest = scoped_writes[-1]
                if latest["type"] == "external.write.applied":
                    external_write = latest
                    external_artifacts = self._collect_scope_artifacts([latest["target"]])
                if (latest["type"] != "external.write.applied"
                        or external_artifacts.get(latest["target"]) != latest["content_sha256"]):
                    external_failure = latest["type"].removeprefix("external.write.")
                    if external_failure == "applied":
                        external_failure = "content_mismatch"
                    if latest["detail"]:
                        external_failure += ": " + latest["detail"]
                    external_artifacts = {}
            else:
                external_artifacts = self._collect_scope_artifacts(self._external_paths(node))
            if not scoped_writes and host == "opencode":
                # OpenCode gates each external write through its own
                # ask/always/reject rules; the kernel verifies that the gate
                # ran. DSH approves through its sandbox mode and one-shot
                # escalation, which the kernel cannot observe, so it records
                # the artifact hash without demanding a kernel-side receipt.
                unapproved_external = sorted(path for path in external_artifacts
                                             if path not in approved)
            artifacts.update(external_artifacts)
        no_change = False
        wrong_content = False
        if node.expected_content_sha256 and not external_failure:
            expected_path = (self._external_paths(node) or list(node.write_scope))[0]
            if (not node.external_scope and graph.access_mode == "workspace-write"
                    and not report.changed_paths):
                existing = current_after.entries.get(expected_path)
                if (existing and existing.kind == "file"
                        and existing.sha256 == node.expected_content_sha256):
                    artifacts[expected_path] = existing.sha256
                    no_change = True
            wrong_content = artifacts.get(expected_path) != node.expected_content_sha256
        elif (not artifacts and graph.adaptive_verification
              and graph.access_mode == "workspace-write"
              and node.write_scope and not node.external_scope and not node.requires
              and not report.rejected_paths and not report.changed_paths
              and all("*" not in path and "?" not in path
                      and (entry := current_after.entries.get(path)) is not None
                      and entry.kind == "file"
                      for path in node.write_scope)):
            prior_artifacts_match = any(
                event.get("type") == "node.completed"
                and all((event.get("artifacts") or {}).get(path) == current_after.entries[path].sha256
                        for path in node.write_scope)
                for event in all_events
            )
            covered_by_check = bool(set(node.verifiers) & available_check_targets(self.project).keys()) or any(
                graph.nodes[dep].kind == "verify" and graph.nodes[dep].check_target
                for dep in affected_subgraph(graph, node.node_id)
            )
            if prior_artifacts_match or covered_by_check:
                for path in node.write_scope:
                    artifacts[path] = current_after.entries[path].sha256
                no_change = True
        rejection = next((event for event in reversed(all_events)
                          if event["type"] == "review.rejected" and event.get("call_id") == call_id), None)
        bound_check = next((event for event in reversed(all_events)
                            if event["type"] == "gate.check"
                            and event.get("call_id") == call_id and event["gate"] == node.check_target), None)
        acceptance = next((event for event in reversed(all_events)
                           if event["type"] == "acceptance.checked" and event["call_id"] == call_id), None)
        diagnostic_check = next((event for event in reversed(all_events)
                                 if event["type"] == "diagnostic.check" and event["call_id"] == call_id), None)
        review_reads = []
        for event in all_events:
            if event["type"] != "review.read" or event["call_id"] != call_id:
                continue
            path = self.project / event["path"]
            if path.is_file() and path.resolve() == path and _hash(path.read_bytes()) == event["file_sha256"]:
                review_reads.append(event)
        evidence_failure = None
        if graph.planned_verification and node.kind == "verify":
            if node.check_target:
                if bound_check is None:
                    evidence_failure = f"{node.check_target} tool receipt is missing"
                elif bound_check["status"] != "pass":
                    evidence_failure = bound_check["diagnostic"] or bound_check["status"]
            elif not (acceptance and acceptance["passed"]):
                evidence_failure = acceptance["findings"] if acceptance else "acceptance verdict is missing"
            elif (graph.adaptive_verification and "verified_inputs" in acceptance
                  and acceptance["verified_inputs"] != state["verified_inputs"]):
                evidence_failure = "fixed verification inputs changed after the acceptance verdict"
        elif graph.planned_verification and node.kind == "review" and not review_reads:
            evidence_failure = "review needs an observed read of a current project file"
        elif node.capability == "diagnose" and node.check_target and not (
                diagnostic_check and diagnostic_check["receipts"]
                and diagnostic_check["status"] in {"pass", "fail"}):
            evidence_failure = "diagnostic reproduction receipt is missing or stale"
        dangerous_used = any(
            event["type"] == "grant.used" and event.get("node_id") == node.node_id
            and event.get("grant_kind") == "dangerous.confirm"
            for event in all_events)
        declared = [resolve_scope(scope, self.project) for scope in node.write_scope]
        destructive = "dangerous.confirm" in node.requires
        destructive_exists = destructive and any(path.exists() for path in declared)
        removed_paths: list[str] = []
        deleted_in_worktree = [
            path for path in report.changed_paths
            if path not in report.rejected_paths
            and path not in current_after.entries
            and (prev := baseline.entries.get(path)) is not None
            and prev.kind == "file"
        ]
        if worktree_path and deleted_in_worktree:
            removed_paths = sorted(deleted_in_worktree)
        elif (not artifacts and node.write_scope and dangerous_used):
            if declared and all(not path.exists() for path in declared):
                removed_paths = [str(path) for path in declared]
        if returned["tool_status"] == "cancelled":
            status = "cancelled"
        elif external_failure:
            status = "blocked"
        elif child_error or interrupted:
            status = "failed"
        elif (unapproved_external or rejection or evidence_failure or report.rejected_paths
              or returned["tool_status"] == "error"):
            status = "failed"
        elif destructive_exists:
            status = "blocked"
        elif wrong_content:
            status = "blocked"
        elif not artifacts and (node.write_scope or node.external_scope) and not removed_paths:
            status = "blocked"
        elif not node.write_scope and report.changed_paths:
            status = "failed"
        else:
            status = "completed"
        diagnostic = (rejection["diagnostic"] if rejection else
                      "external write stopped: " + external_failure if external_failure else
                      interrupted["reason"] if interrupted else
                      evidence_failure if evidence_failure else
                      "child tool error" if child_error else
                      "external write without host approval: " + ", ".join(unapproved_external) if unapproved_external else
                      "write_scope violation: " + ", ".join(report.rejected_paths) if report.rejected_paths else
                      "native subagent error" if returned["tool_status"] == "error" else
                      "dangerous target still exists" if destructive_exists else
                      "file contents differ from the planned SHA-256" if wrong_content else
                      "no accepted artifact" if status == "blocked" else None)
        merge_conflict = False
        committed_paths = sorted(set(artifacts) | set(deleted_in_worktree))
        if worktree_path:
            wt = Path(worktree_path)
            if status == "completed" and committed_paths and not no_change:
                try:
                    commit_info = commit_worktree_changes(wt, node.node_id, committed_paths)
                    merge_mode = self._project_config().worktree_merge_mode
                    if merge_mode == "ask":
                        self._append(run_id, "worktree.mr_ready", node_id=node.node_id, call_id=call_id,
                                     branch=worktree_branch,
                                     base_branch=started.get("worktree_base_branch"),
                                     base_sha=started.get("worktree_base_sha"),
                                     commit_sha=commit_info["commit_sha"],
                                     worktree_path=worktree_path,
                                     changed_paths=commit_info["changed_paths"],
                                     diff_stat=commit_info["diff_stat"])
                    elif merge_mode == "auto":
                        merge_res = merge_worktree_branch(
                            self.project, worktree_branch, started.get("worktree_base_sha", ""),
                            commit_info["changed_paths"],
                            base_branch=started.get("worktree_base_branch"))
                        if merge_res["status"] == "merged":
                            remove_worktree(self.project, wt, branch=worktree_branch, delete_branch=True)
                            self._append(run_id, "worktree.merged", node_id=node.node_id,
                                         branch=worktree_branch, merge_commit=merge_res["merge_commit"],
                                         via="auto")
                        else:
                            remove_worktree(self.project, wt, branch=worktree_branch, delete_branch=False)
                            self._append(run_id, "worktree.merge_conflict", node_id=node.node_id,
                                         branch=worktree_branch,
                                         conflicting_paths=merge_res["conflicting_paths"],
                                         reason=merge_res["reason"])
                            merge_conflict = True
                            status = "blocked"
                            diagnostic = f"worktree merge conflict on {worktree_branch}: {merge_res['reason']}"
                    else:
                        remove_worktree(self.project, wt, branch=worktree_branch, delete_branch=False)
                        self._append(run_id, "worktree.branch_preserved", node_id=node.node_id,
                                     call_id=call_id, branch=worktree_branch,
                                     commit_sha=commit_info["commit_sha"],
                                     changed_paths=commit_info["changed_paths"], via="manual")
                except WorktreeError as exc:
                    remove_worktree(self.project, wt, branch=worktree_branch, delete_branch=False)
                    status = "failed"
                    diagnostic = f"worktree error: {exc}"
            else:
                remove_worktree(self.project, wt, branch=worktree_branch, delete_branch=True)
        fingerprint = _hash(json.dumps({"status": status, "diagnostic": diagnostic,
                                        "paths": report.rejected_paths}, sort_keys=True).encode())
        if ((status == "completed" and artifacts and not no_change or
             graph.adaptive_verification and node.write_scope and report.changed_paths)
                and graph.access_mode != "danger-full-access"):
            cfg = self._project_config()
            facts = diff_facts(baseline, current_after,
                               code_roots=cfg.code_roots, test_roots=cfg.test_roots)
            risk, floor = risk_floor(facts)
            changed_paths, changed_lines = list(facts.paths), facts.changed_lines
            if external_write is not None:
                changed_paths.append(external_write["target"])
                external_lines = external_write.get("changed_lines")
                if external_lines is not None:
                    changed_lines += external_lines
                if (not facts.paths and node.capability == "doc.write"
                        and Path(external_write["target"]).suffix in {".md", ".txt"}
                        and external_lines is not None and external_lines <= 200):
                    risk, floor = Risk.DOCUMENT, frozenset({"scope_guard"})
            if graph.adaptive_verification:
                if (node.capability == "doc.write" and facts.paths
                        and all(Path(path).suffix == ".md" for path in facts.paths)):
                    risk = Risk.DOCUMENT
                floor = {"scope_guard"} | self._adaptive_gates(risk)
            self._append(run_id, "gate.required", node_id=node.node_id, call_id=call_id,
                         risk=risk.name.lower(), gates=sorted(floor),
                         changed_paths=changed_paths, changed_lines=changed_lines,
                         diff=diff_preview(baseline, current_after, facts.paths)
                         if graph.planned_verification else "")
            if graph.adaptive_verification:
                self._record_verification_scope(run_id, current_after)
        self._append(run_id, "node." + status, node_id=node.node_id, call_id=call_id,
                     artifacts=artifacts, rejected_paths=list(report.rejected_paths),
                     removed_paths=removed_paths,
                     **({"outcome": "completed_without_change"} if status == "completed" and no_change else {}),
                     **({"interrupted": True} if interrupted else {}),
                     **({"review_reads": review_reads} if review_reads else {}),
                     **({"review_inputs_sha256": self._check_inputs_digest("test")}
                        if graph.adaptive_verification and status == "completed"
                        and (node.kind == "review" or node.capability == "accept") else {}),
                     **({"acceptance_inputs": acceptance["verified_inputs"]}
                        if status == "completed" and acceptance and "verified_inputs" in acceptance else {}),
                     diagnostic=diagnostic, failure_fingerprint=fingerprint if status in {"failed", "blocked"} else None,
                     evidence=bound_check["receipt"] if bound_check else
                     {"source": "kernel", "command": "check-file-content", "exit": 0,
                      "utc": _utc(), "sha256": node.expected_content_sha256}
                     if status == "completed" and node.expected_content_sha256 else
                     {"source": "host", "command": "native.subagent",
                               "exit": 0 if returned["tool_status"] == "completed"
                               and not child_error and not interrupted else 1,
                               "utc": _utc(), "sha256": returned["output_sha256"],
                               "session_id": child_session_id})
        if rejection:
            producer_id = rejection["affected_node_id"]
            prior = [event for event in all_events if event["type"] == "review.rejected"
                     and event.get("affected_node_id") == producer_id
                     and event.get("diagnostic") == rejection["diagnostic"]
                     and event.get("call_id") != call_id]
            producer = self._graph(run_id).nodes[producer_id]
            used = sum(event["type"] == "dispatch.started" and event.get("node_id") == producer_id
                       for event in all_events)
            if prior or used >= producer.budget["max_attempts"]:
                self._append(run_id, "loop2.escalated", node_id=producer_id,
                             reason="repeated L2 finding" if prior else "max_attempts exhausted",
                             failure_fingerprint=fingerprint)
            else:
                for affected_id in affected_subgraph(self._graph(run_id), producer_id):
                    self._append(run_id, "node.stale", node_id=affected_id,
                                 cause="review.l2.reject", reviewer=node.node_id)
        elif merge_conflict:
            self._append(run_id, "loop2.escalated", node_id=node.node_id,
                         reason="worktree merge conflict", failure_fingerprint=fingerprint)
        elif (status in {"failed", "blocked"} and not external_failure
              and not (bound_check and bound_check["status"] != "pass")
              and not (acceptance and not acceptance["passed"])):
            last_revision = max((index for index, event in enumerate(all_events)
                                 if event["type"] == "plan.revised" and
                                 node.node_id in event["invalidated_nodes"]), default=-1)
            failures = [event for event in self.events(run_id)[last_revision + 1:]
                        if event["type"] in {"node.failed", "node.blocked"}
                        and event.get("node_id") == node.node_id
                        and event.get("failure_fingerprint") == fingerprint]
            used = sum(event["type"] == "dispatch.started" and event.get("node_id") == node.node_id
                       for event in all_events[last_revision + 1:])
            if len(failures) >= 2 or used >= node.budget["max_attempts"]:
                self._append(run_id, "loop2.escalated", node_id=node.node_id,
                             reason="repeated failure fingerprint" if len(failures) >= 2 else "max_attempts exhausted",
                             failure_fingerprint=fingerprint)
            else:
                self._append(run_id, "node.retry", node_id=node.node_id,
                             diagnostic=diagnostic, failure_fingerprint=fingerprint,
                             attempt=used + 1)
        self._maybe_complete(run_id)
        return self._publish_plan(self.state(run_id))

    @_serialized
    def worktree_merge(self, run_id: str, node_id: str, decision: str, *,
                       approver: str = "human", via: str = "host") -> dict:
        """Resolve a pending worktree MR/PR via human approval (merge) or rejection (keep branch)."""
        if approver != "human":
            raise HostBridgeError("worktree merge decision requires human approval")
        if decision not in {"merge", "keep_branch"}:
            raise HostBridgeError("decision must be 'merge' or 'keep_branch'")
        state = self.state(run_id)
        mr = next((item for item in state.get("pending_merges", []) if item["node_id"] == node_id), None)
        if mr is None:
            raise HostBridgeError(f"no pending merge request for node {node_id!r}")
        wt = Path(mr["worktree_path"])
        branch = mr["branch"]
        if decision == "merge":
            merge_res = merge_worktree_branch(
                self.project, branch, mr.get("base_sha", ""), mr.get("changed_paths", ()),
                base_branch=mr.get("base_branch"))
            if merge_res["status"] == "merged":
                remove_worktree(self.project, wt, branch=branch, delete_branch=True)
                self._append(run_id, "worktree.merged", node_id=node_id, branch=branch,
                             merge_commit=merge_res["merge_commit"], via=via)
            else:
                remove_worktree(self.project, wt, branch=branch, delete_branch=False)
                self._append(run_id, "worktree.merge_conflict", node_id=node_id, branch=branch,
                             conflicting_paths=merge_res["conflicting_paths"], reason=merge_res["reason"])
                self._append(run_id, "node.blocked", node_id=node_id,
                             diagnostic=f"worktree merge conflict on {branch}: {merge_res['reason']}")
                self._append(run_id, "loop2.escalated", node_id=node_id,
                             reason="worktree merge conflict")
            self._maybe_complete(run_id)
            return {**self._publish_plan(self.state(run_id)), "merge_result": merge_res}
        remove_worktree(self.project, wt, branch=branch, delete_branch=False)
        self._append(run_id, "worktree.branch_preserved", node_id=node_id, branch=branch,
                     commit_sha=mr.get("commit_sha"), changed_paths=mr.get("changed_paths", []), via=via)
        self._maybe_complete(run_id)
        return {**self._publish_plan(self.state(run_id)),
                "merge_result": {"status": "branch_preserved", "branch": branch}}
