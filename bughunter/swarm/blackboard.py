"""Stigmergic Pheromone Blackboard for BugHunter Swarm.

Provides:
1. SwarmFinding model with mathematical exponential pheromone decay:
     P(t) = base * 2^(-(t - t0) / half_life)
2. Clamping of pheromones to [0.0, 1.0].
3. Predicates for reactive event triggering.
4. Async event stream pub/sub for zero-polling decentralization.
5. Integration with Provenance and MemoryGraftWatchdog.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

from bughunter.swarm.provenance import canonicalize, verify_signature
from bughunter.swarm.safety import MemoryGraftWatchdog


class FindingType(str, Enum):
    TARGET_REGISTERED = "TARGET_REGISTERED"
    SUBDOMAIN = "SUBDOMAIN"
    PORT_OPEN = "PORT_OPEN"
    HTTP_ENDPOINT = "HTTP_ENDPOINT"
    PARAMETER = "PARAMETER"
    TECHNOLOGY = "TECHNOLOGY"
    POTENTIAL_VULN = "POTENTIAL_VULN"
    CVE_MATCH = "CVE_MATCH"
    MISCONFIGURATION = "MISCONFIGURATION"
    EXPLOIT_RESULT = "EXPLOIT_RESULT"
    PROOF_OF_CONCEPT = "PROOF_OF_CONCEPT"
    INTERACTION_RECEIVED = "INTERACTION_RECEIVED"
    NUCLEI_TEMPLATE_DRAFT = "NUCLEI_TEMPLATE_DRAFT"
    FINAL_REPORT = "FINAL_REPORT"


# Half-life decay configurations in seconds
DEFAULT_HALF_LIVES: dict[str, float] = {
    FindingType.PARAMETER.value: 180.0,
    FindingType.HTTP_ENDPOINT.value: 300.0,
    FindingType.PORT_OPEN.value: 900.0,
    FindingType.SUBDOMAIN.value: 1800.0,
    FindingType.POTENTIAL_VULN.value: 3600.0,
    FindingType.CVE_MATCH.value: 7200.0,
    FindingType.EXPLOIT_RESULT.value: 14400.0,
    FindingType.PROOF_OF_CONCEPT.value: 14400.0,
    FindingType.NUCLEI_TEMPLATE_DRAFT.value: 43200.0,
    FindingType.FINAL_REPORT.value: 86400.0,
}


@dataclass
class SwarmFinding:
    """Atomic piece of security intelligence posted to the swarm blackboard."""

    id: str
    campaign_id: str
    agent_name: str
    finding_type: str
    target: str
    title: str
    data: dict[str, Any] = field(default_factory=dict)
    pheromone_base: float = 0.5
    half_life_sec: float = 600.0
    created_at: float = field(default_factory=time.time)
    signature: str = ""
    public_key: str = ""
    fingerprint: str = ""
    superseded_by: Optional[str] = None

    def __post_init__(self) -> None:
        # Pheromone clamp: strictly [0.0, 1.0]
        self.pheromone_base = max(0.0, min(1.0, float(self.pheromone_base)))
        if not self.half_life_sec or self.half_life_sec <= 0:
            self.half_life_sec = DEFAULT_HALF_LIVES.get(self.finding_type, 600.0)
        if not self.fingerprint:
            payload = f"{self.finding_type}:{self.target}:{self.title}:{json.dumps(self.data, sort_keys=True)}"
            self.fingerprint = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def current_pheromone(self, current_time: Optional[float] = None) -> float:
        """Calculate current pheromone level under exponential decay."""
        if self.superseded_by is not None:
            return 0.0
        now = current_time if current_time is not None else time.time()
        elapsed = max(0.0, now - self.created_at)
        return self.pheromone_base * (2.0 ** (-elapsed / self.half_life_sec))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "campaign_id": self.campaign_id,
            "agent_name": self.agent_name,
            "finding_type": self.finding_type,
            "target": self.target,
            "title": self.title,
            "data": self.data,
            "pheromone_base": self.pheromone_base,
            "current_pheromone": round(self.current_pheromone(), 4),
            "half_life_sec": self.half_life_sec,
            "created_at": self.created_at,
            "signature": self.signature,
            "public_key": self.public_key,
            "fingerprint": self.fingerprint,
        }


@dataclass
class Predicate:
    """Reactive trigger rule for agents subscribing to the blackboard."""

    finding_types: Optional[set[str]] = None
    min_pheromone: float = 0.0
    target_pattern: Optional[str] = None
    agent_exclude: Optional[str] = None
    custom_filter: Optional[Callable[[SwarmFinding], bool]] = None

    def matches(self, finding: SwarmFinding, current_time: Optional[float] = None) -> bool:
        if self.finding_types and finding.finding_type not in self.finding_types:
            return False
        if self.agent_exclude and finding.agent_name == self.agent_exclude:
            return False
        if finding.current_pheromone(current_time) < self.min_pheromone:
            return False
        if self.target_pattern and self.target_pattern not in finding.target:
            return False
        if self.custom_filter and not self.custom_filter(finding):
            return False
        return True


class SwarmBlackboard:
    """Stigmergic Blackboard coordinating the decentralized specialist swarm."""

    def __init__(self, campaign_id: str, exploration_bias: float = 1.0) -> None:
        self.campaign_id = campaign_id
        self.exploration_bias = max(0.1, min(2.0, exploration_bias))
        self.findings: dict[str, SwarmFinding] = {}
        self.watchdog = MemoryGraftWatchdog()
        self._finding_seq = 0
        self._subscribers: list[tuple[Predicate, asyncio.Queue[SwarmFinding]]] = []
        self._lock = asyncio.Lock()

    async def write(self, finding: SwarmFinding) -> tuple[bool, str]:
        """Publish a finding to the blackboard with provenance and safety validation."""
        async with self._lock:
            # 1. Watchdog safety check
            allowed, reason = self.watchdog.check_write(
                finding.agent_name, finding.finding_type, finding.fingerprint
            )
            if not allowed:
                return False, f"Watchdog blocked finding: {reason}"

            # 2. Provenance signature verification (if signed)
            if finding.signature and finding.public_key:
                canonical = canonicalize(finding.to_dict())
                if not verify_signature(canonical, finding.signature, finding.public_key):
                    return False, "Cryptographic signature verification failed (tampered payload)"

            # 3. Apply exploration bias
            finding.pheromone_base = max(0.0, min(1.0, finding.pheromone_base * self.exploration_bias))

            # 4. Generate sequential ID if not present
            if not finding.id:
                self._finding_seq += 1
                finding.id = f"sf-{self._finding_seq:04d}"

            self.findings[finding.id] = finding

            # 5. Broadcast to active reactive subscribers
            now = time.time()
            for pred, queue in self._subscribers:
                if pred.matches(finding, now):
                    await queue.put(finding)

            return True, finding.id

    def query(self, predicate: Optional[Predicate] = None) -> list[SwarmFinding]:
        """Query all findings matching a predicate, sorted by current pheromone descending."""
        now = time.time()
        results: list[SwarmFinding] = []
        for finding in self.findings.values():
            if predicate is None or predicate.matches(finding, now):
                results.append(finding)
        results.sort(key=lambda f: f.current_pheromone(now), reverse=True)
        return results

    async def subscribe(self, predicate: Predicate) -> asyncio.Queue[SwarmFinding]:
        """Register a reactive subscription channel for an agent."""
        async with self._lock:
            queue: asyncio.Queue[SwarmFinding] = asyncio.Queue()
            self._subscribers.append((predicate, queue))
            return queue

    def get_stats(self) -> dict[str, Any]:
        now = time.time()
        type_counts: dict[str, int] = defaultdict(int)
        active_pheromones: list[float] = []

        for f in self.findings.values():
            type_counts[f.finding_type] += 1
            p = f.current_pheromone(now)
            if p > 0.05:
                active_pheromones.append(p)

        avg_p = sum(active_pheromones) / len(active_pheromones) if active_pheromones else 0.0
        return {
            "campaign_id": self.campaign_id,
            "total_findings": len(self.findings),
            "active_signals": len(active_pheromones),
            "average_pheromone": round(avg_p, 4),
            "by_type": dict(type_counts),
        }
