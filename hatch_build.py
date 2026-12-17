"""Custom Hatch build hook to bundle frontend/dist into wheel packages."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    """Include built frontend assets at bughunter/web/dist inside wheels."""

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return

        dist_dir = Path(self.root) / "frontend" / "dist"
        if not dist_dir.is_dir():
            return

        force_include = build_data.setdefault("force_include", {})
        for file_path in sorted(dist_dir.rglob("*")):
            if file_path.is_file():
                rel = file_path.relative_to(dist_dir).as_posix()
                force_include[str(file_path)] = f"bughunter/web/dist/{rel}"
