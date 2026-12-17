"""Report service for the Web UI backend."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from bughunter.config.settings import SESSIONS_DIR, ensure_dirs
from bughunter.report.generator import generate_report_from_target_state
from bughunter.target_state.store import load_target_state
from bughunter.web.schemas import ReportContentView


def _report_item(path: Path, kind: str) -> dict[str, str | int]:
    stat = path.stat()
    return {
        "name": path.name,
        "path": str(path.resolve()),
        "kind": kind,
        "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "size_bytes": stat.st_size,
    }


def _default_report_path(target: str, report_format: str) -> Path:
    safe_target = (target or "unknown").replace("/", "_").replace(":", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    fmt = (report_format or "markdown").lower()
    suffix = {
        "html": ".html",
        "json": ".json",
        "sarif": ".sarif.json",
    }.get(fmt, ".md")
    return SESSIONS_DIR / f"report_{timestamp}_{safe_target}{suffix}"


def _kind_for_path(path: Path) -> str:
    name_lower = path.name.lower()
    if name_lower.endswith(".sarif.json") or name_lower.endswith(".sarif"):
        return "sarif"
    if name_lower.endswith(".json"):
        return "json"
    if name_lower.endswith(".html"):
        return "html"
    return "markdown"


def list_reports(limit: int = 50) -> list[dict[str, str | int]]:
    """List recent reports from the sessions directory."""
    ensure_dirs()
    items: list[dict[str, str | int]] = []
    for pattern in ("*.md", "*.html", "*.json", "*.sarif"):
        for path in SESSIONS_DIR.glob(pattern):
            items.append(_report_item(path, _kind_for_path(path)))
    items.sort(key=lambda item: str(item["modified_at"]), reverse=True)
    return items[:limit]


def generate_target_report(
    target: str,
    output_path: str | None = None,
    report_format: str = "markdown",
) -> str:
    """Generate a report from target state and return the saved path."""
    raw = load_target_state(target)
    if not raw:
        raise FileNotFoundError(f"Target state not found: {target}")
    fmt = (report_format or "markdown").lower()
    normalized_format = fmt if fmt in {"markdown", "html", "json", "sarif"} else "markdown"
    path = generate_report_from_target_state(
        raw,
        report_format=normalized_format,
        output_path=str(_default_report_path(target, normalized_format)),
    )
    if output_path:
        destination = Path(output_path)
        destination.write_text(Path(path).read_text(encoding="utf-8"), encoding="utf-8")
        return str(destination.resolve())
    return str(Path(path).resolve())


def read_report_content(path: str) -> ReportContentView:
    """Read a report file for preview, limited to the sessions directory."""
    candidate = resolve_report_path(path)
    kind = _kind_for_path(candidate)
    return ReportContentView(
        path=str(candidate),
        kind=kind,
        content=candidate.read_text(encoding="utf-8"),
    )


def resolve_report_path(path: str) -> Path:
    """Resolve a report path while preventing access outside sessions dir."""
    ensure_dirs()
    candidate = Path(path).resolve()
    sessions_root = SESSIONS_DIR.resolve()

    if sessions_root not in candidate.parents and candidate != sessions_root:
        raise PermissionError(f"Report path is outside sessions dir: {candidate}")
    if not candidate.exists():
        raise FileNotFoundError(f"Report not found: {candidate}")
    if not candidate.is_file():
        raise FileNotFoundError(f"Report is not a file: {candidate}")

    return candidate
