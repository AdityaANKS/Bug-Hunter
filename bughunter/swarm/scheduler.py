"""Swarm Scheduler and Coordinator for BugHunter.

Orchestrates decentralized specialist agents:
- Spawns background tasks for all specialists.
- Seeds the initial target on the blackboard.
- Observes pheromone landscape and stops on budget or convergence.
- Executes safe teardown via CleanupRegistry.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Optional

from bughunter.swarm.agents.classifier import ClassifierSpecialist
from bughunter.swarm.agents.exploit import ExploitSpecialist
from bughunter.swarm.agents.nuclei_author import NucleiAuthorSpecialist
from bughunter.swarm.agents.recon import ReconSpecialist
from bughunter.swarm.agents.report import ReportSpecialist
from bughunter.swarm.blackboard import FindingType, SwarmBlackboard, SwarmFinding
from bughunter.swarm.safety import CleanupRegistry, ScopeGuard


class SwarmCoordinator:
    """Decentralized Swarm Coordinator orchestrating autonomous security research."""

    def __init__(
        self,
        campaign_id: str,
        target: str,
        scope: Optional[list[str]] = None,
        exploration_bias: float = 1.0,
        max_duration_seconds: float = 300.0,
    ) -> None:
        self.campaign_id = campaign_id
        self.target = target
        self.scope = scope or [target]
        self.max_duration = max_duration_seconds
        self.scope_guard = ScopeGuard(allowed_targets=self.scope)
        self.cleanup_registry = CleanupRegistry()
        self.blackboard = SwarmBlackboard(campaign_id, exploration_bias=exploration_bias)

        # Initialize specialists
        self.recon = ReconSpecialist(self.scope_guard)
        self.classifier = ClassifierSpecialist()
        self.exploit = ExploitSpecialist(self.scope_guard, self.cleanup_registry)
        self.nuclei_author = NucleiAuthorSpecialist()
        self.report = ReportSpecialist()

        self.specialists = [
            self.recon,
            self.classifier,
            self.exploit,
            self.nuclei_author,
            self.report,
        ]

    async def run(self, on_event: Optional[Callable[[str, Any], None]] = None) -> str:
        """Runs the autonomous swarm campaign."""
        stop_event = asyncio.Event()

        # 1. Start all specialists as concurrent background tasks and wait for subscriptions
        ready_events = [asyncio.Event() for _ in self.specialists]
        tasks = [
            asyncio.create_task(s.run(self.blackboard, stop_event, ready_event=ev))
            for s, ev in zip(self.specialists, ready_events)
        ]
        await asyncio.gather(*(ev.wait() for ev in ready_events))

        if on_event:
            on_event("swarm_started", {"target": self.target, "specialists": len(self.specialists)})

        # 2. Seed the blackboard with the initial target
        await self.blackboard.write(
            SwarmFinding(
                id="",
                campaign_id=self.campaign_id,
                agent_name="coordinator",
                finding_type=FindingType.TARGET_REGISTERED.value,
                target=self.target,
                title=f"Authorized pentest target: {self.target}",
                data={"seed": True, "scope": self.scope},
                pheromone_base=1.0,
            )
        )

        # 3. Monitor campaign budget & convergence
        start_time = time.time()
        try:
            while time.time() - start_time < self.max_duration:
                await asyncio.sleep(min(2.0, max(0.05, self.max_duration - (time.time() - start_time))))
                stats = self.blackboard.get_stats()
                if on_event:
                    on_event("swarm_tick", stats)

                # If all specialists are idle and active signals decayed to 0
                queues_empty = all(
                    (getattr(s, "_queue", None) is None or s._queue.empty())
                    and not getattr(s, "_busy", False)
                    for s in self.specialists
                )
                processed_any = any(s.processed_count > 0 for s in self.specialists)
                if stats["active_signals"] == 0 and queues_empty and processed_any:
                    break
        finally:
            # 4. Trigger report generation
            await self.blackboard.write(
                SwarmFinding(
                    id="",
                    campaign_id=self.campaign_id,
                    agent_name="coordinator",
                    finding_type=FindingType.FINAL_REPORT.value,
                    target=self.target,
                    title="Campaign Completion Trigger",
                    data={},
                    pheromone_base=1.0,
                )
            )
            await asyncio.sleep(1.0)

            # 5. Stop all specialists cleanly
            stop_event.set()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

            # 6. Execute cleanup hooks
            clean_log = await self.cleanup_registry.run_all()
            if on_event:
                on_event("swarm_cleaned", {"log": clean_log})

        return self.report.build_markdown_report(self.blackboard)
