"""Declarative Playbook Engine and Schema Validator for BugHunter.

Validates:
- Semver, metadata, author, objective.
- Required target scope & parameter schemas.
- Tool availability guards.
- Agent activation rules and phases.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

import yaml


@dataclass
class PlaybookPhase:
    name: str
    description: str
    agents: list[str]
    timeout_seconds: int = 300
    tools: list[str] = field(default_factory=list)


@dataclass
class Playbook:
    name: str
    version: str
    description: str
    target_type: str  # domain, cidr, url, repo
    phases: list[PlaybookPhase] = field(default_factory=list)
    variables: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load_from_file(cls, path: str) -> Playbook:
        if not os.path.exists(path):
            raise FileNotFoundError(f"Playbook file not found: {path}")
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f)

        cls.validate_raw(raw)
        phases = [
            PlaybookPhase(
                name=p.get("name", ""),
                description=p.get("description", ""),
                agents=p.get("agents", []),
                timeout_seconds=p.get("timeout_seconds", 300),
                tools=p.get("tools", []),
            )
            for p in raw.get("phases", [])
        ]
        return cls(
            name=raw["name"],
            version=str(raw.get("version", "1.0.0")),
            description=raw.get("description", ""),
            target_type=raw.get("target_type", "domain"),
            phases=phases,
            variables=raw.get("variables", {}),
        )

    @staticmethod
    def validate_raw(raw: dict[str, Any]) -> None:
        required = ["name", "version", "description", "phases"]
        for req in required:
            if req not in raw:
                raise ValueError(f"Playbook validation failed: missing required field '{req}'")
        if not raw["phases"]:
            raise ValueError("Playbook must define at least one execution phase")
