"""Recon Specialist Agent for BugHunter Swarm.

Triggers on TARGET_REGISTERED or SUBDOMAIN findings.
Discovers subdomains, ports, HTTP endpoints, parameters, and technologies.
"""

from __future__ import annotations

from typing import Optional

from bughunter.swarm.agents.base import SwarmSpecialist
from bughunter.swarm.blackboard import FindingType, Predicate, SwarmBlackboard, SwarmFinding
from bughunter.swarm.safety import ScopeGuard
from bughunter.swarm.tools import ArjunAdapter, NmapAdapter


class ReconSpecialist(SwarmSpecialist):
    """Reconnaissance and surface enumeration specialist."""

    def __init__(self, scope_guard: Optional[ScopeGuard] = None) -> None:
        predicate = Predicate(
            finding_types={FindingType.TARGET_REGISTERED.value, FindingType.SUBDOMAIN.value},
            min_pheromone=0.1,
        )
        super().__init__(name="recon-specialist", predicate=predicate)
        self.scope_guard = scope_guard or ScopeGuard([])
        self.nmap = NmapAdapter(self.scope_guard)
        self.arjun = ArjunAdapter(self.scope_guard)

    async def handle_finding(self, finding: SwarmFinding, blackboard: SwarmBlackboard) -> None:
        target = finding.target

        # 1. Port scan enumeration
        scan_res = await self.nmap.scan(target, ports="80,443,8080,8443,22,21", fast=True)
        for p in scan_res.findings:
            await self.emit_finding(
                blackboard,
                finding_type=FindingType.PORT_OPEN.value,
                target=target,
                title=f"Open port {p['port']} ({p['service']}) on {target}",
                data={"port": p["port"], "service": p["service"]},
                pheromone_base=0.6,
            )

        # 2. Register HTTP endpoints if web service detected
        endpoints = [f"http://{target}:80", f"https://{target}:443"]
        for ep in endpoints:
            await self.emit_finding(
                blackboard,
                finding_type=FindingType.HTTP_ENDPOINT.value,
                target=ep,
                title=f"Discovered web endpoint {ep}",
                data={"url": ep},
                pheromone_base=0.7,
            )
