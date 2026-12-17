"""Agent Debate/Critique Loop for finding validation.

Orchestrates two adversarial perspectives (Attacker + Skeptic) to challenge
each other's conclusions before a finding is accepted. A Judge LLM renders
the final verdict.

Flow:
  1. Attacker argues the finding is valid, proposes PoC evidence
  2. Skeptic challenges the finding, looks for false positives
  3. (Repeat for configured number of rounds)
  4. Judge consolidates all arguments and issues confidence verdict

Integration: Called from solver.py after a fact is marked as a finding,
before it is written to the session state.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class DebateRound:
    """One exchange between Attacker and Skeptic."""
    round_num: int
    attacker_argument: str = ""
    skeptic_rebuttal: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class DebateResult:
    """Final verdict from the debate engine."""
    finding_summary: str = ""
    rounds: list[DebateRound] = field(default_factory=list)
    judge_verdict: str = ""
    confidence: float = 0.0  # 0.0 (false positive) to 1.0 (confirmed valid)
    is_confirmed: bool = False
    reasoning: str = ""
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_summary": self.finding_summary,
            "rounds": [
                {
                    "round": r.round_num,
                    "attacker": r.attacker_argument,
                    "skeptic": r.skeptic_rebuttal,
                }
                for r in self.rounds
            ],
            "judge_verdict": self.judge_verdict,
            "confidence": self.confidence,
            "is_confirmed": self.is_confirmed,
            "reasoning": self.reasoning,
        }


# ── Prompt templates ─────────────────────────────────────────────────

_ATTACKER_SYSTEM = """You are an ATTACKER agent in a vulnerability debate.
Your role is to ARGUE that the following finding is VALID and exploitable.

Provide:
1. Why the finding is a real vulnerability (not a false positive)
2. What evidence supports this conclusion
3. How an attacker could exploit it in practice
4. Potential real-world impact (data breach, RCE, privilege escalation, etc.)

Be specific and cite evidence from tool outputs. Do NOT invent evidence that wasn't observed.
Keep your argument concise (under 300 words)."""

_SKEPTIC_SYSTEM = """You are a SKEPTIC agent in a vulnerability debate.
Your role is to CHALLENGE the finding and look for reasons it might be a FALSE POSITIVE.

Provide:
1. Why the finding might be a false positive or non-exploitable
2. Alternative explanations for the observed behavior
3. What additional evidence would be needed to confirm
4. Common mistakes or misinterpretations that could explain the finding

Be rigorous but fair. If the evidence is overwhelming, acknowledge it.
Keep your argument concise (under 300 words)."""

_JUDGE_SYSTEM = """You are a JUDGE in a vulnerability debate between an Attacker and a Skeptic.

Review all rounds of debate and issue a FINAL VERDICT.

You MUST respond in EXACTLY this JSON format:
{
    "verdict": "CONFIRMED" or "FALSE_POSITIVE" or "NEEDS_MORE_EVIDENCE",
    "confidence": <float 0.0 to 1.0>,
    "reasoning": "<one paragraph explaining your decision>"
}

Rules:
- confidence >= 0.7 and verdict = "CONFIRMED" → finding is accepted
- confidence < 0.3 → finding is likely a false positive
- In between → needs more investigation
- Weight evidence quality over argument quantity
- Err on the side of caution (it's better to miss a real vuln than confirm a false positive)"""


async def _call_debate_llm(
    agent: Any,
    client: Any,
    messages: list[dict[str, Any]],
    *,
    max_tokens: int,
    temperature: float,
    stage_label: str,
) -> str:
    """Invoke LLM for a debate turn using shared kwargs builder and retry/failover."""
    from bughunter.agent.llm_client import (
        _call_with_persistent_retries,
        build_chat_completion_kwargs,
    )

    kwargs = build_chat_completion_kwargs(
        agent,
        messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )
    response, _ = await _call_with_persistent_retries(
        agent,
        lambda: client.chat.completions.create(**kwargs),
        stage_label,
        base_kwargs=kwargs,
    )
    if response and getattr(response, "choices", None):
        return response.choices[0].message.content or ""
    return ""


async def run_debate(
    agent: Any,
    finding_text: str,
    evidence: str = "",
    *,
    max_rounds: int = 2,
    stream_sink: Any = None,
) -> DebateResult:
    """Run a structured debate to validate a finding.

    Args:
        agent: AgentCore instance (used for LLM access)
        finding_text: Description of the finding to debate
        evidence: Raw tool output / evidence supporting the finding
        max_rounds: Number of Attacker-Skeptic exchange rounds (default 2)
        stream_sink: Optional stream sink for status updates

    Returns:
        DebateResult with verdict and confidence score
    """
    import time
    start_time = time.monotonic()
    result = DebateResult(finding_summary=finding_text)

    if stream_sink:
        stream_sink.on_status("🗳️ Debate: Validating finding...")

    # Prepare the finding context
    finding_context = f"## Finding Under Debate\n{finding_text}"
    if evidence:
        if len(evidence) > 2000:
            evidence = evidence[:1000] + "\n...[truncated]...\n" + evidence[-1000:]
        finding_context += f"\n\n## Evidence\n{evidence}"

    debate_history: list[str] = []
    client = agent._get_client()

    for round_num in range(1, max_rounds + 1):
        debate_round = DebateRound(round_num=round_num)

        if stream_sink:
            stream_sink.on_status(f"🗳️ Round {round_num}/{max_rounds}: Attacker arguing...")

        # ── Attacker's turn ──
        attacker_messages = [
            {"role": "system", "content": _ATTACKER_SYSTEM},
            {"role": "user", "content": finding_context},
        ]
        if debate_history:
            attacker_messages.append({
                "role": "user",
                "content": "Previous debate rounds:\n" + "\n\n".join(debate_history),
            })
        attacker_messages.append({
            "role": "user",
            "content": f"Round {round_num}: Make your argument that this finding is VALID.",
        })

        try:
            debate_round.attacker_argument = await _call_debate_llm(
                agent,
                client,
                attacker_messages,
                max_tokens=1024,
                temperature=0.3,
                stage_label=f"Debate-Attacker-R{round_num}",
            )
        except Exception as e:
            debate_round.attacker_argument = f"[Attacker error: {e}]"

        debate_history.append(
            f"**Round {round_num} — Attacker:**\n{debate_round.attacker_argument}"
        )

        if stream_sink:
            stream_sink.on_status(f"🗳️ Round {round_num}/{max_rounds}: Skeptic challenging...")

        # ── Skeptic's turn ──
        skeptic_messages = [
            {"role": "system", "content": _SKEPTIC_SYSTEM},
            {"role": "user", "content": finding_context},
            {"role": "user", "content": "Debate so far:\n" + "\n\n".join(debate_history)},
            {"role": "user", "content": f"Round {round_num}: Challenge the Attacker's argument."},
        ]

        try:
            debate_round.skeptic_rebuttal = await _call_debate_llm(
                agent,
                client,
                skeptic_messages,
                max_tokens=1024,
                temperature=0.3,
                stage_label=f"Debate-Skeptic-R{round_num}",
            )
        except Exception as e:
            debate_round.skeptic_rebuttal = f"[Skeptic error: {e}]"

        debate_history.append(
            f"**Round {round_num} — Skeptic:**\n{debate_round.skeptic_rebuttal}"
        )

        result.rounds.append(debate_round)

    # ── Judge's verdict ──
    if stream_sink:
        stream_sink.on_status("🗳️ Judge rendering verdict...")

    judge_messages = [
        {"role": "system", "content": _JUDGE_SYSTEM},
        {"role": "user", "content": finding_context},
        {"role": "user", "content": "Full debate transcript:\n" + "\n\n".join(debate_history)},
        {"role": "user", "content": "Render your final verdict as JSON."},
    ]

    try:
        judge_text = await _call_debate_llm(
            agent,
            client,
            judge_messages,
            max_tokens=512,
            temperature=0.1,
            stage_label="Debate-Judge",
        )
        result.judge_verdict = judge_text

        # Parse the JSON verdict
        try:
            from bughunter.agent.think_filter import strip_think_tags

            cleaned_judge = strip_think_tags(judge_text)
            json_start = cleaned_judge.find("{")
            json_end = cleaned_judge.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                verdict_data = json.loads(cleaned_judge[json_start:json_end])
                conf_val = verdict_data.get("confidence")
                try:
                    result.confidence = float(conf_val) if conf_val is not None else 0.5
                except (TypeError, ValueError):
                    result.confidence = 0.5
                result.reasoning = str(verdict_data.get("reasoning") or "")
                verdict_str = str(
                    verdict_data.get("verdict") or "NEEDS_MORE_EVIDENCE"
                ).strip().upper()
                result.is_confirmed = (
                    verdict_str == "CONFIRMED" and result.confidence >= 0.7
                )
        except (json.JSONDecodeError, ValueError, TypeError, KeyError):
            # If JSON parsing fails, default to cautious assessment
            result.confidence = 0.5
            result.reasoning = judge_text
            result.is_confirmed = False

    except Exception as e:
        result.judge_verdict = f"[Judge error: {e}]"
        result.confidence = 0.5
        result.is_confirmed = False

    result.duration_seconds = time.monotonic() - start_time

    if stream_sink:
        verdict_emoji = "✅" if result.is_confirmed else "❌" if result.confidence < 0.3 else "⚠️"
        stream_sink.on_status(
            f"🗳️ Debate complete: {verdict_emoji} "
            f"confidence={result.confidence:.0%} "
            f"({'Confirmed' if result.is_confirmed else 'Unconfirmed'})"
        )

    print(
        f"[debate] Finding validation: confidence={result.confidence:.0%} "
        f"confirmed={result.is_confirmed} rounds={len(result.rounds)} "
        f"({result.duration_seconds:.1f}s)",
        file=sys.stderr,
    )

    return result
