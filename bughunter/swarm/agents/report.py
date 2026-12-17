"""Report Specialist Agent for BugHunter Swarm.

Aggregates all findings, verified exploit chains, and evidence from the blackboard.
Generates comprehensive Markdown & JSON vulnerability reports with remediation advice.
"""

from __future__ import annotations

import time

from bughunter.swarm.agents.base import SwarmSpecialist
from bughunter.swarm.blackboard import FindingType, Predicate, SwarmBlackboard, SwarmFinding


class ReportSpecialist(SwarmSpecialist):
    """Automated vulnerability reporting specialist."""

    def __init__(self) -> None:
        predicate = Predicate(
            finding_types={FindingType.FINAL_REPORT.value},
            min_pheromone=0.0,
        )
        super().__init__(name="report-specialist", predicate=predicate)
        self.last_report_markdown = ""

    def build_markdown_report(self, blackboard: SwarmBlackboard) -> str:
        all_findings = list(blackboard.findings.values())
        exploits = [f for f in all_findings if f.finding_type == FindingType.EXPLOIT_RESULT.value]
        potential = [f for f in all_findings if f.finding_type == FindingType.POTENTIAL_VULN.value]
        endpoints = [f for f in all_findings if f.finding_type == FindingType.HTTP_ENDPOINT.value]

        md = []
        md.append("# 🐛 BugHunter Swarm Security Assessment Report")
        md.append(f"**Campaign ID:** {blackboard.campaign_id} | **Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        md.append("## 1. Executive Summary")
        md.append("During this autonomous campaign, BugHunter orchestrated a decentralized swarm of specialist agents.")
        md.append(f"- **Total Discoveries:** {len(all_findings)}")
        md.append(f"- **Endpoints Discovered:** {len(endpoints)}")
        md.append(f"- **Potential Vulnerabilities Flagged:** {len(potential)}")
        md.append(f"- **Verified Exploits with Proof:** {len(exploits)}\n")

        md.append("## 2. Verified Vulnerabilities & Evidence")
        if exploits:
            for idx, ex in enumerate(exploits, 1):
                sev = ex.data.get("severity", "HIGH")
                evidence = ex.data.get("evidence", "N/A")
                md.append(f"### {idx}. {ex.title} [{sev}]")
                md.append(f"- **Target:** {ex.target}")
                md.append(f"- **Discovery Agent:** {ex.agent_name}")
                md.append(f"- **Evidence / Proof:**\n`\n{evidence}\n`")
        else:
            md.append("_No confirmed high-severity exploits observed during this cycle._")

        return "\n".join(md)

    async def handle_finding(self, finding: SwarmFinding, blackboard: SwarmBlackboard) -> None:
        self.last_report_markdown = self.build_markdown_report(blackboard)
