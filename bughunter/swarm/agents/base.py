"""Base Swarm Specialist Agent for BugHunter.

Every specialist:
- Runs an independent reactive loop subscribed to blackboard predicates.
- Owns an Ed25519 keypair and signs every published finding.
- Is rate-limited via a token bucket.
- Shuts down gracefully on stop_event.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Any

from bughunter.swarm.blackboard import Predicate, SwarmBlackboard, SwarmFinding
from bughunter.swarm.provenance import AgentKeyPair, canonicalize
from bughunter.swarm.safety import TokenBucketRateLimiter


class SwarmSpecialist(ABC):
    """Abstract base class for autonomous swarm workers."""

    def __init__(self, name: str, predicate: Predicate, rate_limit: float = 5.0) -> None:
        self.name = name
        self.predicate = predicate
        self.keypair = AgentKeyPair.generate(name)
        self.rate_limiter = TokenBucketRateLimiter(rate_per_sec=rate_limit, burst=10)
        self.processed_count = 0
        self.emitted_count = 0
        self._queue: asyncio.Queue[SwarmFinding] | None = None
        self._busy = False

    async def emit_finding(
        self,
        blackboard: SwarmBlackboard,
        finding_type: str,
        target: str,
        title: str,
        data: dict[str, Any],
        pheromone_base: float = 0.5,
    ) -> tuple[bool, str]:
        """Helper to sign and publish a finding to the blackboard."""
        await self.rate_limiter.wait_for_token(1)

        finding = SwarmFinding(
            id="",
            campaign_id=blackboard.campaign_id,
            agent_name=self.name,
            finding_type=finding_type,
            target=target,
            title=title,
            data=data,
            pheromone_base=pheromone_base,
            public_key=self.keypair.public_key_b64(),
        )
        canonical = canonicalize(finding.to_dict())
        finding.signature = self.keypair.sign(canonical)

        success, result = await blackboard.write(finding)
        if success:
            self.emitted_count += 1
        return success, result

    async def run(
        self,
        blackboard: SwarmBlackboard,
        stop_event: asyncio.Event,
        ready_event: asyncio.Event | None = None,
    ) -> None:
        """Main reactive loop listening to matching events from blackboard."""
        queue = await blackboard.subscribe(self.predicate)
        self._queue = queue
        if ready_event is not None:
            ready_event.set()

        while not stop_event.is_set():
            try:
                # Wait for next matching finding with timeout to check stop_event
                finding = await asyncio.wait_for(queue.get(), timeout=1.0)
                await self.rate_limiter.wait_for_token(1)
                self._busy = True
                try:
                    await self.handle_finding(finding, blackboard)
                    self.processed_count += 1
                finally:
                    self._busy = False
                    queue.task_done()
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception:
                # Log error and continue to keep worker resilient
                continue

    @abstractmethod
    async def handle_finding(self, finding: SwarmFinding, blackboard: SwarmBlackboard) -> None:
        """Process incoming matching finding and optionally publish new ones."""
        pass
