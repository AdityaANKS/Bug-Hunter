"""Automated proof evidence collector for Bug Hunter findings.

Captures tool outputs, timestamps, and structured evidence into per-finding
proof directories for professional reporting and audit trails.

Key design: Raw tool outputs are **condensed** via `extract_key_points()`
into bullet-point summaries capturing only findings, blockings, IPs, ports,
status codes, and other actionable intelligence. This dramatically reduces
token consumption and storage while preserving all important information.

Each confirmed finding gets:
  - evidence.json  — structured metadata with condensed key points
  - timeline.md    — human-readable proof narrative
  - tool_outputs/  — condensed evidence files

Integration points:
  - tool_call_manager._execute_single() → capture_tool_evidence()
  - finding_parser.py → assemble_proof() when finding is recorded
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bughunter.config.settings import CONFIG_DIR


def sanitize_target_dir_name(target: str) -> str:
    """Sanitize a target URL or hostname into a filesystem-safe directory name."""
    return re.sub(r'[:/\\?&=*"<>|]', "_", target)


# ── Key-point extraction patterns ────────────────────────────────────

# Patterns that indicate important lines to keep
_KEEP_PATTERNS = [
    # Findings & vulnerabilities
    re.compile(r"(vuln|exploit|inject|xss|sqli|rce|lfi|ssrf|csrf|bypass|payload)", re.I),
    re.compile(r"(finding|critical|high|medium|low|warning|alert|detected)", re.I),
    re.compile(r"(CVE-\d{4}-\d+)", re.I),

    # Network / ports / services
    re.compile(r"(\d+/tcp|/udp)\s+(open|closed|filtered)", re.I),
    re.compile(r"(open port|service|version|banner)", re.I),
    re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"),

    # HTTP status & responses
    re.compile(r"(status[:\s]*[1-5]\d{2}|HTTP/\d)", re.I),
    re.compile(r"(200 ok|301 |302 |403 |404 |500 |401 )", re.I),
    re.compile(r"(redirect|forbidden|unauthorized|not found|server error)", re.I),

    # Auth & credentials
    re.compile(r"(password|credential|token|secret|api.key|session|cookie)", re.I),
    re.compile(r"(login|auth|admin|root|user)", re.I),

    # URLs & endpoints
    re.compile(r"https?://\S+", re.I),
    re.compile(r"(/api/|/admin|/login|/upload|/config|\.env|\.git)", re.I),

    # Blocking / errors
    re.compile(r"(blocked|denied|refused|timeout|error|failed|waf)", re.I),
    re.compile(r"(firewall|rate.limit|captcha|ban)", re.I),

    # Technology fingerprints
    re.compile(r"(apache|nginx|iis|tomcat|wordpress|php|node|python|java|\.net)", re.I),
    re.compile(r"(server:|x-powered-by:|content-type:)", re.I),

    # Flags / CTF
    re.compile(r"(flag\{|ctf\{|key\{)", re.I),
]

# Max length for condensed output
_MAX_CONDENSED_LENGTH = 800
_MAX_KEY_POINTS = 20


def extract_key_points(raw_output: str, tool_name: str = "") -> str:
    """Extract only the important key points from raw tool output.

    Reduces verbose tool output to a concise bullet-point summary
    containing only findings, blockings, IPs, ports, status codes,
    and other actionable intelligence.

    Args:
        raw_output: The full raw tool output string
        tool_name: Name of the tool (for context-aware extraction)

    Returns:
        Condensed string with key points as bullet items
    """
    if not raw_output or len(raw_output) < 100:
        return raw_output  # Already short enough

    lines = raw_output.split("\n")
    key_lines: list[str] = []
    seen: set[str] = set()

    for line in lines:
        stripped = line.strip()
        if not stripped or len(stripped) < 5:
            continue

        # Check if line matches any important pattern
        is_important = any(p.search(stripped) for p in _KEEP_PATTERNS)

        if is_important:
            # Deduplicate and truncate long lines
            normalized = stripped[:120]
            if normalized not in seen:
                seen.add(normalized)
                key_lines.append(f"• {stripped[:150]}")

        if len(key_lines) >= _MAX_KEY_POINTS:
            break

    if not key_lines:
        # No patterns matched — take first and last meaningful lines as summary
        meaningful = [line.strip() for line in lines if line.strip() and len(line.strip()) > 10]
        if meaningful:
            key_lines.append(f"• {meaningful[0][:150]}")
            if len(meaningful) > 1:
                key_lines.append(f"• ... ({len(meaningful)} lines total)")
                key_lines.append(f"• {meaningful[-1][:150]}")

    # Build condensed output
    header = f"[{tool_name}] " if tool_name else ""
    condensed = header + "\n".join(key_lines)

    if len(condensed) > _MAX_CONDENSED_LENGTH:
        condensed = condensed[:_MAX_CONDENSED_LENGTH] + "\n... [condensed]"

    return condensed


@dataclass
class ToolEvidence:
    """A single piece of evidence from a tool execution."""
    tool_name: str
    args: dict[str, Any]
    output: str  # This is now the CONDENSED output
    raw_length: int = 0  # Original output length before condensing
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_seconds: float = 0.0
    success: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "args": {k: str(v)[:100] for k, v in self.args.items()},  # Condense args too
            "key_points": self.output,
            "raw_output_length": self.raw_length,
            "timestamp": self.timestamp,
            "duration_seconds": round(self.duration_seconds, 1),
            "success": self.success,
        }


class ProofCollector:
    """Manages evidence accumulation per session.

    Captures tool call results during a pentest session and assembles
    them into structured proof documents when findings are recorded.

    Key points extraction ensures only actionable intelligence is stored,
    reducing token consumption and storage by ~90% vs raw output.
    """

    def __init__(self, base_dir: str | Path | None = None):
        if base_dir is None:
            base_dir = CONFIG_DIR / "proofs"
        self._base_dir = Path(base_dir)
        self._evidence_buffer: list[ToolEvidence] = []
        self._session_start = datetime.now(timezone.utc).isoformat()
        self._target: str = ""

    def set_target(self, target: str) -> None:
        """Set the current target for proof organization, isolating buffers per target."""
        if self._target and target != self._target:
            self.clear_buffer()
        self._target = target

    def capture_tool_evidence(
        self,
        tool_name: str,
        args: dict[str, Any],
        output: str,
        duration_seconds: float = 0.0,
        success: bool = True,
    ) -> None:
        """Record a tool execution result as condensed evidence.

        Automatically extracts key points from raw output to save tokens.
        """
        raw_length = len(output)
        condensed = extract_key_points(output, tool_name)

        evidence = ToolEvidence(
            tool_name=tool_name,
            args=args,
            output=condensed,
            raw_length=raw_length,
            duration_seconds=duration_seconds,
            success=success,
        )
        self._evidence_buffer.append(evidence)

    def assemble_proof(
        self,
        finding_id: str,
        finding_summary: str,
        severity: str = "unknown",
        vuln_type: str = "",
        *,
        debate_result: Any = None,
    ) -> str:
        """Create a proof directory for a confirmed finding.

        Returns:
            Path to the proof directory
        """
        # Build proof directory
        target_safe = sanitize_target_dir_name(self._target) if self._target else ""
        if not target_safe:
            target_safe = "unknown_target"
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        proof_dir = self._base_dir / target_safe / f"{timestamp}_{finding_id}"
        proof_dir.mkdir(parents=True, exist_ok=True)

        # ── evidence.json — compact, key-points only ──
        evidence_data = {
            "finding_id": finding_id,
            "finding_summary": finding_summary,
            "severity": severity,
            "vuln_type": vuln_type,
            "target": self._target,
            "session_start": self._session_start,
            "proof_assembled_at": datetime.now(timezone.utc).isoformat(),
            "evidence_count": len(self._evidence_buffer),
            "total_raw_bytes_saved": sum(
                e.raw_length - len(e.output) for e in self._evidence_buffer
            ),
            "evidence": [e.to_dict() for e in self._evidence_buffer],
        }

        if debate_result is not None:
            evidence_data["debate"] = (
                debate_result.to_dict()
                if hasattr(debate_result, "to_dict")
                else str(debate_result)
            )

        evidence_path = proof_dir / "evidence.json"
        evidence_path.write_text(
            json.dumps(evidence_data, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        # ── timeline.md — condensed, key points only ──
        timeline = self._build_timeline(finding_summary, severity, vuln_type, debate_result)
        timeline_path = proof_dir / "timeline.md"
        timeline_path.write_text(timeline, encoding="utf-8")

        saved_bytes = sum(e.raw_length - len(e.output) for e in self._evidence_buffer)
        print(
            f"[proof] Evidence assembled: {proof_dir} "
            f"({len(self._evidence_buffer)} items, saved ~{saved_bytes:,} bytes via condensing)",
            file=sys.stderr,
        )

        return str(proof_dir)

    def _build_timeline(
        self,
        finding_summary: str,
        severity: str,
        vuln_type: str,
        debate_result: Any = None,
    ) -> str:
        """Build a concise, key-points-only timeline."""
        lines = [
            f"# {vuln_type or 'Security Finding'}",
            "",
            f"**Target:** {self._target}",
            f"**Severity:** {severity.upper()}",
            f"**Summary:** {finding_summary}",
            f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            "",
            "---",
            "",
            "## Key Evidence",
            "",
        ]

        for i, evidence in enumerate(self._evidence_buffer):
            ts = evidence.timestamp.split("T")[1][:8] if "T" in evidence.timestamp else ""
            icon = "✅" if evidence.success else "❌"
            lines.append(f"### {i + 1}. {evidence.tool_name} {icon} ({ts}, {evidence.duration_seconds:.1f}s)")

            # Show key points directly — already condensed
            lines.append("```")
            lines.append(evidence.output)
            lines.append("```")
            lines.append("")

        if debate_result is not None and hasattr(debate_result, "confidence"):
            lines.extend([
                "---",
                f"## Debate: {debate_result.confidence:.0%} confidence "
                f"({'Confirmed' if debate_result.is_confirmed else 'Unconfirmed'})",
                f"> {debate_result.reasoning}",
                "",
            ])

        lines.append("---")
        lines.append("*Bug Hunter Proof Collector — key points only*")
        return "\n".join(lines)

    def clear_buffer(self) -> None:
        """Clear the evidence buffer (e.g., after proof assembly)."""
        self._evidence_buffer.clear()

    @property
    def evidence_count(self) -> int:
        """Number of evidence items in the buffer."""
        return len(self._evidence_buffer)


# ── Module-level singleton ───────────────────────────────────────────

_proof_collector: ProofCollector | None = None


def get_proof_collector() -> ProofCollector:
    """Get or create the global proof collector instance."""
    global _proof_collector
    if _proof_collector is None:
        _proof_collector = ProofCollector()
    return _proof_collector


def reset_proof_collector() -> None:
    """Reset the global proof collector instance and clear buffered evidence."""
    global _proof_collector
    if _proof_collector is not None:
        _proof_collector.clear_buffer()
    _proof_collector = None


def capture_tool_evidence(
    tool_name: str,
    args: dict[str, Any],
    output: str,
    duration_seconds: float = 0.0,
    success: bool = True,
) -> None:
    """Convenience function to capture evidence via the global collector."""
    get_proof_collector().capture_tool_evidence(
        tool_name, args, output, duration_seconds, success,
    )
