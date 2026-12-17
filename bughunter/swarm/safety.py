"""Safety, Hardening, and Robustness Subsystems for BugHunter Swarm.

Includes:
1. TokenBucketRateLimiter — per-agent rate limiter against runaway feedback loops.
2. MemoryGraftWatchdog — detects memory injection, burst floods, and type-spoofing.
3. CleanupRegistry — deterministic resource cleanup upon campaign completion or cancel.
4. ScopeGuard — strict target boundary enforcement and shell injection prevention.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional


class TokenBucketRateLimiter:
    """Per-agent token bucket rate limiter to throttle event/action loops."""

    def __init__(self, rate_per_sec: float = 5.0, burst: int = 10) -> None:
        self.rate = rate_per_sec
        self.burst = burst
        self.tokens = float(burst)
        self.last_update = time.time()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: int = 1) -> bool:
        async with self._lock:
            now = time.time()
            elapsed = now - self.last_update
            self.last_update = now
            self.tokens = min(float(self.burst), self.tokens + elapsed * self.rate)

            if self.tokens >= tokens:
                self.tokens -= tokens
                return True
            return False

    async def wait_for_token(self, tokens: int = 1) -> None:
        while not await self.acquire(tokens):
            await asyncio.sleep(0.1)


@dataclass
class MemoryGraftWatchdog:
    """Watchdog detecting memory graft and prompt poisoning attempts.

    Flags:
    - Burst writes: more than N writes in 1 second.
    - Repeated title/content fingerprints.
    - Type spoofing: agent generating finding types outside its declared role.
    """

    max_writes_per_sec: int = 10
    max_repeat_fingerprints: int = 4
    _recent_writes: dict[str, deque[float]] = field(default_factory=lambda: defaultdict(deque))
    _fingerprints: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    _allowed_types_by_agent: dict[str, set[str]] = field(default_factory=lambda: {
        "recon": {"TARGET_REGISTERED", "SUBDOMAIN", "PORT_OPEN", "HTTP_ENDPOINT", "PARAMETER", "TECHNOLOGY"},
        "classifier": {"POTENTIAL_VULN", "CVE_MATCH", "MISCONFIGURATION", "ATTACK_VECTOR"},
        "exploit": {"EXPLOIT_RESULT", "PROOF_OF_CONCEPT", "INTERACTION_RECEIVED"},
        "nuclei_author": {"NUCLEI_TEMPLATE_DRAFT"},
        "report": {"FINAL_REPORT", "CAMPAIGN_SUMMARY"},
    })

    def _resolve_role(self, agent_name: str) -> str:
        normalized = agent_name.strip().lower().replace("-", "_")
        for role in sorted(self._allowed_types_by_agent.keys(), key=len, reverse=True):
            if normalized == role or normalized.startswith(f"{role}_"):
                return role
        return normalized.split("_")[0]

    def check_write(self, agent_name: str, finding_type: str, fingerprint: str) -> tuple[bool, str]:
        now = time.time()

        # 1. Burst write detection (per agent)
        recent = self._recent_writes[agent_name]
        while recent and now - recent[0] > 1.0:
            recent.popleft()
        recent.append(now)
        if len(recent) > self.max_writes_per_sec:
            return False, f"Burst write limit exceeded ({len(recent)}/sec)"

        # 2. Repeated content fingerprint detection
        self._fingerprints[fingerprint] += 1
        if self._fingerprints[fingerprint] > self.max_repeat_fingerprints:
            return False, f"Excessive identical content writes for fingerprint: {fingerprint[:16]}..."

        # 3. Agent type privilege boundary check
        agent_role = self._resolve_role(agent_name)
        allowed = self._allowed_types_by_agent.get(agent_role)
        if allowed is not None and finding_type not in allowed:
            return False, f"Agent role '{agent_role}' unauthorized to publish finding type '{finding_type}'"

        return True, ""


class CleanupRegistry:
    """Tracks test artifacts, reverse shells, active sessions, and processes for safe teardown."""

    def __init__(self) -> None:
        self._hooks: list[tuple[str, Callable[[], Awaitable[None] | None]]] = []
        self._executed = False
        self._lock = asyncio.Lock()

    def register(self, description: str, hook: Callable[[], Awaitable[None] | None]) -> None:
        self._hooks.append((description, hook))

    async def run_all(self) -> list[str]:
        async with self._lock:
            if self._executed:
                return []
            self._executed = True
            log: list[str] = []

            for desc, hook in reversed(self._hooks):
                try:
                    res = hook()
                    if asyncio.iscoroutine(res):
                        await res
                    log.append(f"Cleaned: {desc}")
                except Exception as e:
                    log.append(f"Error cleaning {desc}: {e}")
            self._hooks.clear()
            return log


class ScopeGuard:
    """Strict validation for target scope and sanitization of command arguments."""

    DANGEROUS_SHELL_PATTERNS = re.compile(r"[;&|$><]|\$\([\s\S]*?\)")

    def __init__(self, allowed_targets: list[str], excluded_targets: Optional[list[str]] = None) -> None:
        self.allowed = allowed_targets or []
        self.excluded = excluded_targets or []

    def is_in_scope(self, target: str) -> bool:
        target = target.strip().lower()
        if not self.allowed:
            return True

        # Check exclusions first
        for ex in self.excluded:
            if self._match(target, ex):
                return False

        # Check allowances
        return any(self._match(target, al) for al in self.allowed)

    @staticmethod
    def _extract_host(value: str) -> str:
        from bughunter.agent.scope_guard import target_host

        return target_host(value)

    def _match(self, target: str, pattern: str) -> bool:
        from bughunter.agent.scope_guard import host_matches_pattern

        p_norm = pattern.strip().lower()
        t_norm = target.strip().lower()
        if t_norm == p_norm:
            return True
        return host_matches_pattern(t_norm, p_norm)

    @staticmethod
    def is_destructive(command: str) -> bool:
        from bughunter.agent.scope_guard import is_destructive_command

        return is_destructive_command(command)

    def sanitize_argument(self, arg: str) -> str:
        """Check for and neutralize shell injection characters."""
        if self.DANGEROUS_SHELL_PATTERNS.search(arg):
            raise ValueError(f"Command argument contains prohibited shell metacharacters: {arg}")
        return arg
