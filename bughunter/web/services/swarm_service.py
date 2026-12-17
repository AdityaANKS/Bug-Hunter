"""Web Service for Swarm and Playbook management in BugHunter Web UI."""

from __future__ import annotations

import asyncio
import glob
import os
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Optional

import yaml

from bughunter.swarm import SwarmCoordinator
from bughunter.swarm.osint import (
    CensysClient,
    GitHubSearchClient,
    GitLabSearchClient,
    ShodanClient,
)

# Global registry of active and completed swarm campaigns
active_campaigns: dict[str, dict[str, Any]] = {}
_background_tasks: set[asyncio.Task[Any]] = set()


def _get_playbook_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "playbooks"


def list_available_playbooks() -> list[dict[str, Any]]:
    playbook_dir = str(_get_playbook_dir())
    files = glob.glob(os.path.join(playbook_dir, "*.yaml"))
    results = []
    for f in files:
        try:
            with open(f, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
                results.append({
                    "name": data.get("name", os.path.basename(f).replace(".yaml", "")),
                    "version": str(data.get("version", "1.0.0")),
                    "target_type": data.get("target_type", "domain"),
                    "description": data.get("description", ""),
                    "phases": len(data.get("phases", [])),
                })
        except Exception:
            continue
    return results


def get_playbook_detail(name: str) -> Optional[dict[str, Any]]:
    if not name or not name.strip():
        raise PermissionError("Playbook name cannot be empty")
    decoded = urllib.parse.unquote(name)
    for candidate in (name, decoded):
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
            raise PermissionError(f"Path traversal blocked for playbook: {name}")

    playbook_dir = _get_playbook_dir().resolve()
    path = (playbook_dir / f"{decoded.strip()}.yaml").resolve()
    if not path.is_relative_to(playbook_dir) or path == playbook_dir:
        raise PermissionError(f"Path traversal blocked for playbook: {name}")
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


async def start_swarm_campaign(
    target: str,
    scope: Optional[list[str]] = None,
    exploration_bias: float = 1.0,
    max_duration_seconds: float = 180.0,
) -> str:
    campaign_id = f"camp-{uuid.uuid4().hex[:8]}"
    coordinator = SwarmCoordinator(
        campaign_id=campaign_id,
        target=target,
        scope=scope or [target],
        exploration_bias=exploration_bias,
        max_duration_seconds=max_duration_seconds,
    )

    event_history: list[dict[str, Any]] = []
    active_campaigns[campaign_id] = {
        "campaign_id": campaign_id,
        "target": target,
        "status": "running",
        "coordinator": coordinator,
        "events": event_history,
        "report": "",
    }

    def on_event(name: str, payload: Any):
        event_history.append({"event": name, "data": payload})

    async def _runner():
        try:
            report = await coordinator.run(on_event=on_event)
            active_campaigns[campaign_id]["status"] = "completed"
            active_campaigns[campaign_id]["report"] = report
        except Exception as e:
            active_campaigns[campaign_id]["status"] = "error"
            active_campaigns[campaign_id]["error"] = str(e)

    task = asyncio.create_task(_runner())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return campaign_id


def get_campaign_status(campaign_id: str) -> Optional[dict[str, Any]]:
    record = active_campaigns.get(campaign_id)
    if not record:
        return None
    coord: SwarmCoordinator = record["coordinator"]
    stats = coord.blackboard.get_stats()
    findings = [f.to_dict() for f in coord.blackboard.findings.values()]
    return {
        "campaign_id": campaign_id,
        "target": record["target"],
        "status": record["status"],
        "stats": stats,
        "findings": findings,
        "report": record.get("report", ""),
        "recent_events": record["events"][-15:],
    }


async def run_osint_search(target: str, providers: Optional[list[str]] = None) -> dict[str, Any]:
    provs = {"shodan", "censys", "github", "gitlab"} if providers is None else set(providers)
    results = {}

    if "shodan" in provs:
        shodan = ShodanClient()
        results["shodan"] = [a.__dict__ for a in await shodan.search_host(target)]
    if "censys" in provs:
        censys = CensysClient()
        results["censys"] = [a.__dict__ for a in await censys.search_names(target)]
    if "github" in provs:
        gh = GitHubSearchClient()
        results["github"] = [a.__dict__ for a in await gh.search_leaks(target)]
    if "gitlab" in provs:
        gl = GitLabSearchClient()
        results["gitlab"] = [a.__dict__ for a in await gl.search_leaks(target)]

    return {"target": target, "results": results}
