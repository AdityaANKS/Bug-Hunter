"""Dynamic system prompt assembly for AgentCore.

Optimized with prompt caching — the static portions of the system prompt
are cached with @lru_cache so they don't get rebuilt on every round.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Optional

from bughunter.agent.prompts import (
    AUTO_PENTEST_INSTRUCTION,
    CODE_AUDIT_PHP_INSTRUCTION,
    RECON_INSTRUCTION,
    SAST_CODE_REVIEW_INSTRUCTION,
    WAF_BYPASS_KNOWLEDGE,
    build_system_prompt,
)


# Cache the recon instruction variant without personnel dim
# (computed once via string replacements, reused every round)
@lru_cache(maxsize=1)
def _recon_no_personnel() -> str:
    """Pre-compute the RECON_INSTRUCTION with personnel dimension disabled."""
    return (
        RECON_INSTRUCTION.replace(
            "### Dimension 4: Personnel Information ⚡ Conditional",
            "### Dimension 4: Personnel Information ⚡ Conditional (not activated — user did not mention social engineering/personnel tracking)",
        )
        .replace(
            "- [ ] Name & Title",
            "- [x] Name & Title (not activated, skipped)",
        )
        .replace(
            "- [ ] Birthday & Phone",
            "- [x] Birthday & Phone (not activated, skipped)",
        )
        .replace(
            "- [ ] Email Address",
            "- [x] Email Address (not activated, skipped)",
        )
        .replace(
            "- [ ] Social Media Accounts (Twitter, LinkedIn, GitHub, etc.)",
            "- [x] Social Media Accounts (not activated, skipped)",
        )
        .replace(
            "- [ ] Cross-platform Correlation (search other platforms using username/email, check emails in historical commits)",
            "- [x] Cross-platform Correlation (not activated, skipped)",
        )
    )


# Recon trigger keywords (frozen set for O(1) substring matching)
_RECON_TRIGGERS = frozenset([
    "gather", "collect", "reconnaissance", "recon", "osint",
    "social engineering", "social eng", "investigate", "author",
    "personnel", "intelligence", "analysistarget", "targetanalysis",
    "asset discovery", "subdomain",
])


def _has_recon_trigger(user_input: str) -> bool:
    """Check if user input contains any recon trigger keyword."""
    user_lower = user_input.lower()
    return any(trigger in user_lower for trigger in _RECON_TRIGGERS)


# Cache the last built prompt to avoid rebuilding when params haven't changed
_prompt_cache: dict[str, str] = {}


_WAF_TRIGGERS = frozenset(["waf", "bypass", "preg_", "md5", "filter", "tamper", "sqli", "xss", "cmd"])
_PHP_AUDIT_TRIGGERS = frozenset([
    "php", "ctf", "flag", "highlight_file", "show_source",
    "preg_match", "preg_replace", "$_session", "code audit", "source code",
])
_SAST_TRIGGERS = frozenset([
    "sast", "code review", "code audit", "source code", "semgrep",
    "static analysis", "repo scan", "audit repo",
])


def _has_any(text: str, triggers: frozenset[str]) -> bool:
    lowered = text.lower()
    return any(t in lowered for t in triggers)


def build_dynamic_system_prompt(
    *,
    target: Optional[str],
    phase: Optional[str],
    skill_context: Optional[str],
    mcp_tools: list[dict],
    enable_personnel_dim: bool,
    auto_mode: bool,
    user_input: Optional[str],
    kb_context: str,
) -> str:
    """Build the dynamic system prompt for one turn with caching & on-demand blocks."""
    combined_input = f"{user_input or ''}\n{skill_context or ''}"
    include_recon = bool(user_input and _has_recon_trigger(user_input))
    include_waf = (phase in ("Vulnerability Discovery", "Exploitation")) or _has_any(
        combined_input, _WAF_TRIGGERS
    )
    include_php_audit = _has_any(combined_input, _PHP_AUDIT_TRIGGERS)
    include_sast = _has_any(combined_input, _SAST_TRIGGERS)

    skill_digest = hashlib.sha256((skill_context or "").encode("utf-8")).hexdigest()[:12]
    tool_names = ",".join(
        str(t.get("name", "")) for t in (mcp_tools or []) if isinstance(t, dict)
    )
    tools_digest = hashlib.sha256(tool_names.encode("utf-8")).hexdigest()[:12]
    cache_key = (
        f"{target}|{phase}|{skill_digest}|{tools_digest}|{enable_personnel_dim}|"
        f"{auto_mode}|{include_recon}|{include_waf}|{include_php_audit}|{include_sast}"
    )

    if cache_key in _prompt_cache and not kb_context:
        return _prompt_cache[cache_key]

    prompt = build_system_prompt(
        target=target,
        phase=phase,
        skill_context=skill_context,
        mcp_tools=mcp_tools,
        enable_personnel_dim=enable_personnel_dim,
    )

    if auto_mode:
        prompt += "\n\n" + AUTO_PENTEST_INSTRUCTION

    if include_recon:
        if enable_personnel_dim:
            prompt += "\n\n" + RECON_INSTRUCTION
        else:
            prompt += "\n\n" + _recon_no_personnel()

    if include_waf:
        prompt += "\n\n" + WAF_BYPASS_KNOWLEDGE

    if include_php_audit:
        prompt += "\n\n" + CODE_AUDIT_PHP_INSTRUCTION

    if include_sast:
        prompt += "\n\n" + SAST_CODE_REVIEW_INSTRUCTION

    # Cache before adding kb_context (which may change per round)
    _prompt_cache.clear()
    _prompt_cache[cache_key] = prompt

    if kb_context:
        prompt += "\n\n" + kb_context

    return prompt
