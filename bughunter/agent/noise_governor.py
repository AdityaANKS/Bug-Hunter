"""Adaptive per-host token bucket rate limiter and WAF backoff governor.

Optimized from REDCELL's NoiseGovernor with:
- Accurate monotonic refill math after wait
- AIMD gradual delay recovery on clean responses (record_success)
- Broad WAF / rate-limit detection (429, 503, Retry-After, Cloudflare 1015)
- 'off' profile + optional loopback bypass for local targets/tests
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from bughunter.agent.scope_guard import as_ip, target_host

NOISE_PROFILES: dict[str, dict[str, float]] = {
    "off": {"delay": 0.0, "burst": 1000, "backoff_factor": 1.0, "max_delay": 0.0},
    "quiet": {"delay": 3.0, "burst": 1, "backoff_factor": 2.0, "max_delay": 30.0},
    "balanced": {"delay": 0.35, "burst": 5, "backoff_factor": 1.5, "max_delay": 10.0},
    "aggressive": {"delay": 0.05, "burst": 15, "backoff_factor": 1.25, "max_delay": 5.0},
}

_RATE_LIMIT_RE = re.compile(
    r"(?:\b(?:429|503|1015)\b|too many requests|rate[-_\s]*limit|retry[-_\s]*after)",
    re.IGNORECASE,
)


def extract_governor_host(target: str) -> str:
    """Normalize URL/host/target string to a canonical host key."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.hostname:
            return target_host(parsed.hostname)
    return target_host(raw)


def _is_loopback(host: str) -> bool:
    if host in {"localhost", "::1"}:
        return True
    ip = as_ip(host)
    return bool(ip is not None and ip.is_loopback)


@dataclass
class HostBucket:
    tokens: float
    last_refill: float = field(default_factory=time.monotonic)
    delay: float = 0.35
    clean_streak: int = 0
    backoff_count: int = 0


class NoiseGovernor:
    """Per-host rate limiter with adaptive WAF/429 backoff and AIMD recovery."""

    def __init__(self, profile: str = "balanced", *, pace_loopback: bool = False) -> None:
        normalized = (profile or "balanced").strip().lower()
        if normalized not in NOISE_PROFILES:
            normalized = "balanced"
        cfg = NOISE_PROFILES[normalized]
        self.profile: str = normalized
        self.base_delay: float = float(cfg["delay"])
        self.burst: int = int(cfg["burst"])
        self.backoff_factor: float = float(cfg["backoff_factor"])
        self.max_delay: float = float(cfg["max_delay"])
        self.pace_loopback = pace_loopback
        self._buckets: dict[str, HostBucket] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, target: str) -> float:
        """Acquire permission to send a request to target, sleeping if paced."""
        if self.profile == "off" or self.base_delay <= 0.0:
            return 0.0

        host = extract_governor_host(target)
        if not host:
            return 0.0
        if not self.pace_loopback and _is_loopback(host):
            return 0.0

        wait = 0.0
        async with self._lock:
            bucket = self._buckets.get(host)
            if bucket is None:
                bucket = HostBucket(tokens=float(self.burst), delay=self.base_delay)
                self._buckets[host] = bucket

            now = time.monotonic()
            elapsed = max(0.0, now - bucket.last_refill)
            if bucket.delay > 0:
                bucket.tokens = min(float(self.burst), bucket.tokens + elapsed / bucket.delay)
            else:
                bucket.tokens = float(self.burst)
            bucket.last_refill = now

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return 0.0

            missing = 1.0 - bucket.tokens
            wait = max(0.01, missing * bucket.delay)

        await asyncio.sleep(wait)

        async with self._lock:
            bucket = self._buckets[host]
            now = time.monotonic()
            elapsed = max(0.0, now - bucket.last_refill)
            if bucket.delay > 0:
                bucket.tokens = min(float(self.burst), bucket.tokens + elapsed / bucket.delay)
            bucket.last_refill = now
            bucket.tokens = max(0.0, bucket.tokens - 1.0)
        return wait

    def backoff(self, target: str) -> None:
        """Increase delay for a host when 429/503/rate-limit signals are observed."""
        if self.profile == "off":
            return
        host = extract_governor_host(target)
        if not host:
            return
        bucket = self._buckets.get(host)
        if bucket is None:
            bucket = HostBucket(tokens=float(self.burst), delay=self.base_delay)
            self._buckets[host] = bucket
        bucket.delay = min(self.max_delay, max(self.base_delay, bucket.delay * self.backoff_factor))
        bucket.clean_streak = 0
        bucket.backoff_count += 1

    def record_success(self, target: str) -> None:
        """Gradually recover host delay after consecutive clean responses (AIMD)."""
        if self.profile == "off":
            return
        host = extract_governor_host(target)
        if not host:
            return
        bucket = self._buckets.get(host)
        if bucket is None or bucket.delay <= self.base_delay:
            return
        bucket.clean_streak += 1
        if bucket.clean_streak >= 3:
            bucket.delay = max(self.base_delay, bucket.delay * 0.75)
            bucket.clean_streak = 0

    def observe_output(self, target: str, output: str) -> bool:
        """Inspect tool output and either back off or record clean progress."""
        if _RATE_LIMIT_RE.search((output or "")[:3000]):
            self.backoff(target)
            return True
        self.record_success(target)
        return False

    def stats(self) -> dict[str, dict[str, float | int]]:
        return {
            host: {
                "delay": round(b.delay, 3),
                "tokens": round(b.tokens, 2),
                "backoff_count": b.backoff_count,
            }
            for host, b in self._buckets.items()
        }
