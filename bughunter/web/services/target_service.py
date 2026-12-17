"""Target-state service for the Web UI backend."""

from __future__ import annotations

import json
from pathlib import Path

from bughunter.agent.context import SessionState
from bughunter.config.settings import TARGETS_DIR, ensure_dirs
from bughunter.target_state.store import (
    clear_target_state,
    diff_target_state_snapshots,
    get_target_state_preview,
    list_target_snapshots,
    load_target_state,
    merge_target_findings,
    rollback_target_state,
    triage_target_finding,
)
from bughunter.web.schemas import (
    TargetPreviewView,
    TargetSnapshotView,
    TargetStateDiffView,
    TargetView,
)


def list_targets(limit: int = 20) -> list[TargetView]:
    """List recent targets from persisted target state."""
    ensure_dirs()
    items: list[tuple[float, TargetView]] = []
    for state_path in TARGETS_DIR.glob("*/state.json"):
        try:
            raw = json.loads(state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                continue
            items.append((_mtime(state_path), _build_target_view(raw)))
        except (json.JSONDecodeError, OSError, TypeError, ValueError):
            continue
    items.sort(key=lambda item: item[0], reverse=True)
    return [view for _, view in items[:limit]]


def get_target(target: str) -> TargetView | None:
    """Load a single target view."""
    try:
        raw = load_target_state(target)
    except (json.JSONDecodeError, OSError, ValueError):
        return None
    if not isinstance(raw, dict) or not raw:
        return None
    try:
        return _build_target_view(raw)
    except (TypeError, ValueError):
        return None


def get_target_raw(target: str) -> dict | None:
    """Load raw target state."""
    try:
        return load_target_state(target)
    except (json.JSONDecodeError, OSError, ValueError):
        return None


def get_snapshots(target: str) -> list[TargetSnapshotView]:
    """Return target snapshots."""
    return [TargetSnapshotView(**item) for item in list_target_snapshots(target)]


def get_preview(target: str, snapshot_id: str | None = None) -> TargetPreviewView | None:
    """Return a preview of the resume plan for a target or snapshot."""
    raw = get_target_state_preview(target, snapshot_id=snapshot_id)
    if not raw:
        return None
    return TargetPreviewView(**raw)


def get_diff(
    target: str, from_snapshot_id: str, to_snapshot_id: str | None = None
) -> TargetStateDiffView | None:
    """Return a diff between two snapshots, or a snapshot and current state."""
    raw = diff_target_state_snapshots(target, from_snapshot_id, to_snapshot_id=to_snapshot_id)
    if not raw:
        return None
    return TargetStateDiffView(**raw)


def rollback_target(target: str, snapshot_id: str) -> bool:
    """Rollback target state to a snapshot."""
    return rollback_target_state(target, snapshot_id) is not None


def clear_target(target: str) -> bool:
    """Clear a target state tree."""
    return clear_target_state(target)


def triage_finding(target: str, finding_id: str, status: str, *, note: str = "") -> dict | None:
    """Update triage/verification status for a finding in target state."""
    return triage_target_finding(target, finding_id, status, note=note)


def merge_findings(target: str, primary_id: str, duplicate_ids: list[str]) -> dict | None:
    """Fold duplicate findings into a canonical finding."""
    return merge_target_findings(target, primary_id, duplicate_ids)


def get_target_coverage(target: str) -> dict | None:
    """Compute attack surface and tool coverage stats for a persisted target."""
    raw = load_target_state(target)
    if not isinstance(raw, dict) or not raw:
        return None
    ignored_keys = {"resume_meta", "resume_summary", "finding_meta", "recon_meta", "runtime_meta"}
    sanitized = {k: v for k, v in raw.items() if k not in ignored_keys and v is not None}
    session = SessionState(**sanitized)
    cov = session.get_coverage_summary() if hasattr(session, "get_coverage_summary") else {}
    cov["token_usage"] = dict(getattr(session, "token_usage", {}) or {})
    return cov


def _build_target_view(raw: dict) -> TargetView:
    ignored_keys = {"resume_meta", "resume_summary", "finding_meta", "recon_meta", "runtime_meta"}
    sanitized = {
        k: v
        for k, v in raw.items()
        if k not in ignored_keys and v is not None
    }
    session = SessionState(**sanitized)
    resume_meta = raw.get("resume_meta")
    if not isinstance(resume_meta, dict):
        resume_meta = {}
    return TargetView(
        target=session.target or str(resume_meta.get("target") or "unknown"),
        schema_version=int(raw.get("schema_version") or 1),
        phase=session.phase.value if hasattr(session.phase, "value") else str(session.phase),
        findings_count=len(session.findings),
        verified_count=len(session.get_verified_findings()),
        pending_count=len(session.get_pending_findings()),
        candidate_count=len(session.get_candidate_findings())
        if hasattr(session, "get_candidate_findings")
        else 0,
        pending_verification_count=(
            len(session.get_pending_verification_findings())
            if hasattr(session, "get_pending_verification_findings")
            else 0
        ),
        manual_review_count=len(session.get_manual_review_findings())
        if hasattr(session, "get_manual_review_findings")
        else 0,
        resume_strategy=str(resume_meta.get("resume_strategy") or ""),
        resume_reason=str(resume_meta.get("resume_strategy_reason") or ""),
        coverage=session.get_coverage_summary() if hasattr(session, "get_coverage_summary") else {},
        token_usage=dict(getattr(session, "token_usage", {}) or {}),
        constraints=session.task_constraints.model_dump(mode="json")
        if hasattr(session, "task_constraints")
        else {},
        constraint_violations=list(getattr(session, "constraint_violations", []) or []),
        constraint_violation_events=[
            item.model_dump(mode="json") if hasattr(item, "model_dump") else item
            for item in (getattr(session, "constraint_violation_events", []) or [])
        ],
        raw=raw,
    )


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0
