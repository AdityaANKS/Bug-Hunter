"""Proof service for the Bug Hunter Web UI backend."""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Any


def sanitize_target_dir_name(target: str) -> str:
    """Sanitize a target URL or identifier into a safe directory name."""
    return re.sub(r'[:/\\?&=*"<>|]', "_", target)


def _get_proofs_dir() -> Path:
    import bughunter.config.settings as settings_mod

    return settings_mod.CONFIG_DIR / "proofs"


def _validate_target(target: str, proofs_dir: Path) -> list[Path]:
    """Validate target string against traversal and return candidate directories under proofs_dir."""
    if not target or not target.strip():
        raise PermissionError("Target cannot be empty")

    raw = target.strip()
    decoded = urllib.parse.unquote(raw)
    is_url = bool(re.match(r"^https?://", raw, re.IGNORECASE))

    for candidate in (raw, decoded):
        stripped = candidate.strip()
        lowered = candidate.lower()
        if (
            "\x00" in candidate
            or "\\" in candidate
            or ".." in candidate
            or "%2e%2e" in lowered
            or "%5c" in lowered
            or "%2f" in lowered
            or stripped in {".", ".."}
        ):
            raise PermissionError(f"Path traversal blocked for target: {target}")
        if not is_url and "/" in candidate:
            raise PermissionError(f"Path traversal blocked for target: {target}")

    sanitized = sanitize_target_dir_name(raw)
    if not sanitized or sanitized in {".", ".."}:
        raise PermissionError(f"Invalid target: {target}")

    proofs_root = proofs_dir.resolve()
    candidates: list[Path] = []
    seen: set[Path] = set()

    candidate_names = [sanitized]
    if raw != sanitized and not re.search(r'[/\\]', raw):
        candidate_names.append(raw)

    for name in candidate_names:
        resolved = (proofs_root / name).resolve()
        if not resolved.is_relative_to(proofs_root) or resolved == proofs_root:
            raise PermissionError(f"Path traversal blocked for target: {target}")
        if resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)

    return candidates


def _validate_proof_id(proof_id: str, target_dir: Path, proofs_dir: Path) -> Path:
    """Validate proof_id against traversal and verify containment under proofs_dir."""
    if not proof_id or not proof_id.strip():
        raise PermissionError("Proof ID cannot be empty")

    raw = proof_id.strip()
    decoded = urllib.parse.unquote(raw)
    for candidate in (raw, decoded):
        stripped = candidate.strip()
        lowered = candidate.lower()
        if (
            "\x00" in candidate
            or ".." in candidate
            or "/" in candidate
            or "\\" in candidate
            or "%2f" in lowered
            or "%5c" in lowered
            or "%2e%2e" in lowered
            or stripped in {".", ".."}
        ):
            raise PermissionError(f"Path traversal blocked for proof_id: {proof_id}")

    proofs_root = proofs_dir.resolve()
    proof_dir = (target_dir / raw).resolve()
    if not proof_dir.is_relative_to(proofs_root) or proof_dir == proofs_root:
        raise PermissionError(f"Path traversal blocked for proof_id: {proof_id}")
    return proof_dir


def list_proofs(target: str | None = None) -> list[dict[str, Any]]:
    """List collected proof packages."""
    proofs_dir = _get_proofs_dir()
    if target is not None:
        target_dirs = _validate_target(target, proofs_dir)
    else:
        if not proofs_dir.exists():
            return []
        target_dirs = list(proofs_dir.glob("*"))

    if not proofs_dir.exists():
        return []

    results = []
    for t_dir in target_dirs:
        if not t_dir.is_dir():
            continue
        for item in sorted(t_dir.glob("*"), reverse=True):
            if not item.is_dir():
                continue
            evidence_json = item / "evidence.json"
            timeline_md = item / "timeline.md"

            if evidence_json.exists():
                try:
                    meta = json.loads(evidence_json.read_text(encoding="utf-8"))
                    results.append({
                        "proof_id": item.name,
                        "target": t_dir.name,
                        "finding_id": meta.get("finding_id", ""),
                        "finding_summary": meta.get("finding_summary", ""),
                        "severity": meta.get("severity", "unknown"),
                        "vuln_type": meta.get("vuln_type", ""),
                        "evidence_count": meta.get("evidence_count", 0),
                        "total_raw_bytes_saved": meta.get("total_raw_bytes_saved", 0),
                        "assembled_at": meta.get("proof_assembled_at", ""),
                        "has_timeline": timeline_md.exists(),
                        "path": str(item),
                    })
                except Exception:
                    pass

    return results


def get_proof_detail(target: str, proof_id: str) -> dict[str, Any]:
    """Get full proof details including evidence JSON, timeline markdown, and tool outputs."""
    proofs_dir = _get_proofs_dir()
    target_dirs = _validate_target(target, proofs_dir)

    proof_dir: Path | None = None
    for t_dir in target_dirs:
        candidate = _validate_proof_id(proof_id, t_dir, proofs_dir)
        if candidate.exists():
            proof_dir = candidate
            break

    if proof_dir is None:
        return {"found": False, "proof_id": proof_id, "error": "Proof directory not found"}

    evidence_json = proof_dir / "evidence.json"
    timeline_md = proof_dir / "timeline.md"
    outputs_dir = proof_dir / "tool_outputs"

    meta = {}
    if evidence_json.exists():
        try:
            meta = json.loads(evidence_json.read_text(encoding="utf-8"))
        except Exception:
            pass

    timeline = ""
    if timeline_md.exists():
        try:
            timeline = timeline_md.read_text(encoding="utf-8")
        except Exception:
            pass

    tool_outputs = []
    if outputs_dir.exists() and outputs_dir.is_dir():
        for out_file in sorted(outputs_dir.glob("*.txt")):
            try:
                tool_outputs.append({
                    "name": out_file.name,
                    "content": out_file.read_text(encoding="utf-8"),
                })
            except Exception:
                pass

    return {
        "found": True,
        "proof_id": proof_id,
        "target": target,
        "evidence": meta,
        "timeline": timeline,
        "tool_outputs": tool_outputs,
    }
