"""Classifier Specialist Agent for BugHunter Swarm.

Triggers on raw recon findings (PORT_OPEN, HTTP_ENDPOINT, PARAMETER) > 0.2 pheromone.
Analyzes attack vectors, classifies CVEs, identifies misconfigurations, and ranks severity.
"""

from __future__ import annotations

from bughunter.swarm.agents.base import SwarmSpecialist
from bughunter.swarm.blackboard import FindingType, Predicate, SwarmBlackboard, SwarmFinding


class ClassifierSpecialist(SwarmSpecialist):
    """Triage and vulnerability classifier specialist."""

    def __init__(self) -> None:
        predicate = Predicate(
            finding_types={
                FindingType.PORT_OPEN.value,
                FindingType.HTTP_ENDPOINT.value,
                FindingType.PARAMETER.value,
            },
            min_pheromone=0.2,
        )
        super().__init__(name="classifier-specialist", predicate=predicate)

    async def handle_finding(self, finding: SwarmFinding, blackboard: SwarmBlackboard) -> None:
        ft = finding.finding_type
        target = finding.target

        if ft == FindingType.PORT_OPEN.value:
            service = finding.data.get("service", "")
            port = finding.data.get("port", "")
            if "http" in service or port in ("80", "443", "8080", "8443"):
                await self.emit_finding(
                    blackboard,
                    finding_type=FindingType.POTENTIAL_VULN.value,
                    target=target,
                    title=f"Web attack surface exposed on port {port}",
                    data={"category": "web", "service": service, "confidence": "medium"},
                    pheromone_base=0.65,
                )

        elif ft == FindingType.HTTP_ENDPOINT.value:
            # Check for high-risk paths
            url = finding.data.get("url", target)
            for path in ["/api/v1", "/login", "/admin", "/.git/HEAD", "/graphql"]:
                probe_url = url.rstrip("/") + path
                await self.emit_finding(
                    blackboard,
                    finding_type=FindingType.POTENTIAL_VULN.value,
                    target=probe_url,
                    title=f"High-value endpoint pattern: {probe_url}",
                    data={"category": "api_or_auth", "url": probe_url},
                    pheromone_base=0.8,
                )
