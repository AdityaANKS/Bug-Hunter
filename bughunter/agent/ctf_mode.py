"""CTF flag state-machine helpers for AgentCore."""

from __future__ import annotations

import re
from typing import Optional

from bughunter.agent.think_filter import strip_think_tags


def detect_flag_claim(output: str) -> Optional[str]:
    """Detect if the LLM claims to have found a flag."""
    flag_patterns = [
        r"(NSSCTF\{[^}]+\})",
        r"(CTF\{[^}]+\})",
        r"(flag\{[^}]+\})",
        r"(Flag\{[^}]+\})",
        r"(FLAG\{[^}]+\})",
    ]
    for pattern in flag_patterns:
        match = re.search(pattern, output, re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def update_ctf_state(agent, response_text: str, result_should_continue: bool) -> bool:
    """Update flag claim/verification state and return should_continue."""
    clean_text = strip_think_tags(response_text or "")
    clean_lower = clean_text.lower()

    if agent.runtime.claimed_flag and not agent.runtime.flag_verified:
        phrase_markers = [
            "verification successful",
            "verification passed",
            "recurrencesuccess",
            "confirmflag",
            "flagcorrect",
            "submitsuccess",
            "flag getsuccess",
            "flaggetsuccess",
            "getsuccess",
            "turn upflag",
            "flag found",
            "successget",
            "gotflag",
            "got itflag",
            "successturn up",
            "solve challengecomplete",
            "solve challengesuccess",
        ]
        word_markers = ("verified", "confirmed")
        if any(marker in clean_lower for marker in phrase_markers) or any(
            re.search(rf"\b{word}\b", clean_lower) for word in word_markers
        ):
            agent.runtime.flag_verified = True

    if agent.runtime.is_ctf_mode and agent.runtime.claimed_flag and not agent.runtime.flag_verified:
        flag_in_notes_count = sum(
            1 for note in agent.context.state.notes if agent.runtime.claimed_flag in note
        )
        if flag_in_notes_count >= 2:
            agent.runtime.flag_verified = True
        elif flag_in_notes_count >= 1 and agent.runtime.claimed_flag in clean_text:
            agent.runtime.flag_verified = True

    claimed_flag = detect_flag_claim(clean_text)
    if claimed_flag:
        if not agent.runtime.claimed_flag:
            agent.runtime.claimed_flag = claimed_flag
            agent.runtime.flag_verified = False
            result_should_continue = True
        elif agent.runtime.claimed_flag == claimed_flag and not agent.runtime.flag_verified:
            agent.runtime.flag_claim_count += 1
            if agent.runtime.flag_claim_count >= 3:
                agent.runtime.flag_verified = True
            else:
                result_should_continue = True

    if agent.runtime.is_ctf_mode and not result_should_continue:
        if not agent.runtime.flag_verified or not agent.runtime.claimed_flag:
            result_should_continue = True

    if agent.runtime.flag_verified and agent.runtime.claimed_flag:
        agent.runtime.post_flag_rounds += 1
        if agent.runtime.post_flag_rounds >= 2:
            result_should_continue = False
    if agent.runtime.flag_verified and agent.runtime.claimed_flag and result_should_continue:
        # Once the flag is verified, allow only a short wrap-up window.
        if agent.runtime.post_flag_rounds >= 1 and "[done]" not in clean_lower:
            result_should_continue = False

    return result_should_continue
