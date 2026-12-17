"""Autonomous Nuclei Template Author Specialist Agent.

Triggers on high-pheromone novel findings or confirmed exploit results.
Synthesizes valid YAML Nuclei templates for automated regression testing and human review,
saving them to ./drafts/nuclei/<id>.yaml and publishing NUCLEI_TEMPLATE_DRAFT.
"""

from __future__ import annotations

import hashlib
import os
import re

import yaml

from bughunter.swarm.agents.base import SwarmSpecialist
from bughunter.swarm.blackboard import FindingType, Predicate, SwarmBlackboard, SwarmFinding


class NucleiAuthorSpecialist(SwarmSpecialist):
    """Autonomous template author specialist."""

    def __init__(self, drafts_dir: str = "drafts/nuclei") -> None:
        predicate = Predicate(
            finding_types={FindingType.EXPLOIT_RESULT.value, FindingType.POTENTIAL_VULN.value},
            min_pheromone=0.7,
        )
        super().__init__(name="nuclei-author-specialist", predicate=predicate)
        self.drafts_dir = drafts_dir
        os.makedirs(self.drafts_dir, exist_ok=True)

    def generate_template_yaml(self, finding: SwarmFinding) -> str:
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "-", finding.title.lower())[:40]
        tpl_id = f"bughunter-{safe_name}"
        severity = finding.data.get("severity", "medium").lower()

        template = {
            "id": tpl_id,
            "info": {
                "name": finding.title,
                "author": "bughunter-swarm-ai",
                "severity": severity,
                "description": f"Autonomously authored template from finding: {finding.title}",
                "tags": ["bughunter", "swarm", severity],
            },
            "http": [
                {
                    "method": "GET",
                    "path": ["{{BaseURL}}"],
                    "matchers-condition": "and",
                    "matchers": [
                        {
                            "type": "status",
                            "status": [200],
                        }
                    ],
                }
            ],
        }
        return yaml.dump(template, sort_keys=False)

    async def handle_finding(self, finding: SwarmFinding, blackboard: SwarmBlackboard) -> None:
        tpl_content = self.generate_template_yaml(finding)
        file_hash = hashlib.sha256(tpl_content.encode("utf-8")).hexdigest()[:8]
        filename = f"{finding.id or 'find'}-{file_hash}.yaml"
        filepath = os.path.join(self.drafts_dir, filename)

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(tpl_content)

        await self.emit_finding(
            blackboard,
            finding_type=FindingType.NUCLEI_TEMPLATE_DRAFT.value,
            target=finding.target,
            title=f"Nuclei template drafted: {filename}",
            data={"template_path": filepath, "content": tpl_content},
            pheromone_base=0.8,
        )
