"""Lightweight milestone chaining and Git checkpoint tracking across multiple runs."""

from __future__ import annotations

import json
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")


class MilestoneError(ValueError):
    """Raised when a milestone definition or transition is invalid."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _milestones_dir(project: Path) -> Path:
    root = Path(project).resolve()
    cybertron_dir = root / ".cybertron"
    if cybertron_dir.is_symlink():
        raise MilestoneError(".cybertron may not be a symlink")
    path = cybertron_dir / "milestones"
    if path.is_symlink():
        raise MilestoneError(".cybertron/milestones may not be a symlink")
    return path


def _milestone_path(project: Path, milestone_id: str) -> Path:
    if not isinstance(milestone_id, str) or not _ID_RE.fullmatch(milestone_id):
        raise MilestoneError("milestone_id must match ^[a-z0-9][a-z0-9_-]{0,47}$")
    path = _milestones_dir(project) / f"{milestone_id}.json"
    if path.is_symlink():
        raise MilestoneError("milestone file may not be a symlink")
    return path


def _write_atomic(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    draft = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".ms-", delete=False) as handle:
            draft = Path(handle.name)
            handle.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        draft.replace(path)
    finally:
        if draft is not None:
            draft.unlink(missing_ok=True)


def checkpoint_node_spec(milestone_id: str, stage_id: str, title: str, tag_name: str) -> dict[str, Any]:
    """Build a validated vector-prime Git checkpoint node requiring human vcs.write approval."""
    return {
        "node_id": f"checkpoint-{stage_id}",
        "kind": "task",
        "capability": "vcs.checkpoint",
        "role": "vector-prime",
        "objective": (
            f"Create approved Git checkpoint for milestone {milestone_id!r} stage {stage_id!r} "
            f"({title}) with tag {tag_name!r}"
        ),
        "write_scope": [],
        "requires": ["vcs.write"],
        "acceptance": [
            f"Approved git commit and tag {tag_name!r} recorded with real command receipt",
        ],
        "verifiers": ["scope_guard"],
    }


def create_milestone(project: Path, milestone_id: str, title: str,
                     stages: list[dict[str, Any]], *, goal: str = "") -> dict[str, Any]:
    path = _milestone_path(project, milestone_id)
    if path.exists():
        raise MilestoneError(f"milestone {milestone_id!r} already exists")
    if not isinstance(title, str) or not title.strip():
        raise MilestoneError("milestone title is required")
    if not isinstance(stages, list) or not stages:
        raise MilestoneError("milestone requires at least one stage")
    seen: set[str] = set()
    normalized_stages: list[dict[str, Any]] = []
    for raw in stages:
        if not isinstance(raw, Mapping):
            raise MilestoneError("each stage must be an object")
        stage_id = raw.get("stage_id")
        stage_title = raw.get("title")
        if not isinstance(stage_id, str) or not _ID_RE.fullmatch(stage_id):
            raise MilestoneError(f"invalid stage_id: {stage_id!r}")
        if stage_id in seen:
            raise MilestoneError(f"duplicate stage_id: {stage_id!r}")
        if not isinstance(stage_title, str) or not stage_title.strip():
            raise MilestoneError(f"stage {stage_id!r} requires a title")
        seen.add(stage_id)
        depends_on = raw.get("depends_on", [])
        if not isinstance(depends_on, list) or any(not isinstance(dep, str) or dep not in seen for dep in depends_on):
            raise MilestoneError(f"stage {stage_id!r} depends_on must reference earlier stages")
        tag = raw.get("tag") or f"ms-{milestone_id}-{stage_id}"
        normalized_stages.append({
            "stage_id": stage_id,
            "title": stage_title.strip(),
            "objective": str(raw.get("objective") or stage_title).strip(),
            "depends_on": list(depends_on),
            "run_id": raw.get("run_id"),
            "status": "pending",
            "checkpoint": {
                "status": "pending",
                "tag": str(tag).strip(),
                "commit_sha": None,
                "checkpoint_run_id": None,
                "updated_utc": None,
            },
        })
    now = _utc()
    milestone = {
        "schema_version": 1,
        "milestone_id": milestone_id,
        "title": title.strip(),
        "goal": (goal or title).strip(),
        "status": "active",
        "created_utc": now,
        "updated_utc": now,
        "stages": normalized_stages,
        "next_checkpoint": None,
    }
    _write_atomic(path, milestone)
    return milestone


def load_milestone(project: Path, milestone_id: str) -> dict[str, Any]:
    path = _milestone_path(project, milestone_id)
    if not path.is_file():
        raise MilestoneError(f"milestone {milestone_id!r} does not exist")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MilestoneError(f"corrupt milestone {milestone_id!r}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise MilestoneError(f"unsupported milestone schema for {milestone_id!r}")
    return data


def list_milestones(project: Path) -> list[dict[str, Any]]:
    directory = _milestones_dir(project)
    if not directory.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            items.append(load_milestone(project, path.stem))
        except MilestoneError:
            continue
    return items


def attach_stage_run(project: Path, milestone_id: str, stage_id: str, run_id: str) -> dict[str, Any]:
    if not isinstance(run_id, str) or not run_id.strip():
        raise MilestoneError("run_id is required")
    milestone = load_milestone(project, milestone_id)
    stage = next((item for item in milestone["stages"] if item["stage_id"] == stage_id), None)
    if stage is None:
        raise MilestoneError(f"unknown stage_id {stage_id!r}")
    stage["run_id"] = run_id.strip()
    if stage["status"] == "pending":
        stage["status"] = "running"
    milestone["updated_utc"] = _utc()
    _write_atomic(_milestone_path(project, milestone_id), milestone)
    return milestone


def sync_milestone(project: Path, milestone_id: str, run_states: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    milestone = load_milestone(project, milestone_id)
    next_checkpoint = None
    all_done = True
    for stage in milestone["stages"]:
        run_id = stage.get("run_id")
        if run_id and run_id in run_states:
            rstatus = run_states[run_id].get("status")
            if rstatus == "completed":
                stage["status"] = "completed"
                cp = stage["checkpoint"]
                if cp["status"] == "pending":
                    cp["status"] = "ready_for_approval"
                    cp["updated_utc"] = _utc()
            elif rstatus == "superseded":
                superseded_by = run_states[run_id].get("superseded_by")
                if superseded_by:
                    stage["run_id"] = superseded_by
            elif rstatus in {"running", "ready", "blocked"}:
                stage["status"] = rstatus
        cp = stage["checkpoint"]
        if cp["status"] == "ready_for_approval" and next_checkpoint is None:
            next_checkpoint = {
                "milestone_id": milestone_id,
                "stage_id": stage["stage_id"],
                "tag": cp["tag"],
                "requires_approval": "vcs.write",
                "node_spec": checkpoint_node_spec(milestone_id, stage["stage_id"], stage["title"], cp["tag"]),
            }
        if stage["status"] != "completed" or cp["status"] not in {"created", "skipped"}:
            all_done = False
    milestone["next_checkpoint"] = next_checkpoint
    milestone["status"] = "completed" if all_done else "active"
    milestone["updated_utc"] = _utc()
    _write_atomic(_milestone_path(project, milestone_id), milestone)
    return milestone


def record_stage_checkpoint(project: Path, milestone_id: str, stage_id: str, *,
                            status: str, commit_sha: str | None = None,
                            tag: str | None = None,
                            checkpoint_run_id: str | None = None) -> dict[str, Any]:
    if status not in {"created", "skipped", "rejected"}:
        raise MilestoneError("checkpoint status must be created, skipped, or rejected")
    milestone = load_milestone(project, milestone_id)
    stage = next((item for item in milestone["stages"] if item["stage_id"] == stage_id), None)
    if stage is None:
        raise MilestoneError(f"unknown stage_id {stage_id!r}")
    cp = stage["checkpoint"]
    cp["status"] = status
    if commit_sha:
        cp["commit_sha"] = str(commit_sha).strip()
    if tag:
        cp["tag"] = str(tag).strip()
    if checkpoint_run_id:
        cp["checkpoint_run_id"] = str(checkpoint_run_id).strip()
    cp["updated_utc"] = _utc()
    milestone["updated_utc"] = _utc()
    if all(item["status"] == "completed" and item["checkpoint"]["status"] in {"created", "skipped"}
           for item in milestone["stages"]):
        milestone["status"] = "completed"
    if (milestone.get("next_checkpoint") or {}).get("stage_id") == stage_id:
        milestone["next_checkpoint"] = None
    _write_atomic(_milestone_path(project, milestone_id), milestone)
    return milestone
