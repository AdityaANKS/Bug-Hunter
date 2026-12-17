"""Skill context selection helpers for AgentCore."""

from __future__ import annotations

import sys
from typing import Any, Optional

_dispatcher_singleton: Any = None
_last_dispatched_skill: str | None = None
_skill_context_cache: dict[tuple[str, bool], tuple[str | None, str | None]] = {}


def _get_dispatcher() -> Any:
    global _dispatcher_singleton
    if _dispatcher_singleton is None:
        from bughunter.skills.dispatcher import SkillDispatcher

        _dispatcher_singleton = SkillDispatcher()
    return _dispatcher_singleton


def get_last_dispatched_skill() -> str | None:
    """Return the name of the last skill dispatched (for UI feedback)."""
    return _last_dispatched_skill


def get_active_skill_context(
    user_input: Optional[str] = None,
    *,
    allow_default: bool = True,
) -> Optional[str]:
    """Get context from the most relevant Skill based on user input (cached)."""
    global _last_dispatched_skill
    prev_skill = _last_dispatched_skill
    key = ((user_input or "").strip(), bool(allow_default))
    if key in _skill_context_cache:
        skill_name, cached_ctx = _skill_context_cache[key]
        _last_dispatched_skill = skill_name
        return cached_ctx

    _last_dispatched_skill = None

    if user_input:
        try:
            dispatcher = _get_dispatcher()
            skill = dispatcher.dispatch(user_input, allow_default=allow_default)
            if skill:
                skill_name = skill.get("name", "unknown")
                _last_dispatched_skill = skill_name
                refs = skill.get("references", [])
                ref_count = len(refs)

                if skill_name != prev_skill:
                    print(
                        f"[skill] Activated: {skill_name}"
                        + (f" ({ref_count} references available)" if ref_count else ""),
                        file=sys.stderr,
                    )

                context = skill.get("content", "")
                if refs:
                    ref_list = ", ".join(refs[:10])
                    if len(refs) > 10:
                        ref_list += f", ... ({len(refs)} total)"
                    context += f"\n\n## Available Reference Documentation\nThe following reference documents can be loaded on-demand via load_skill_reference(skill_name=\"{skill_name}\", reference_name=\"<filename>\"): {ref_list}"
                if len(_skill_context_cache) >= 64:
                    _skill_context_cache.clear()
                _skill_context_cache[key] = (skill_name, context)
                return context
        except Exception:
            pass

    if allow_default:
        try:
            from bughunter.skills.loader import load_skill_by_name

            skill = load_skill_by_name("pentest-flow")
            if skill:
                _last_dispatched_skill = "pentest-flow"
                if prev_skill != "pentest-flow":
                    print("[skill] Activated: pentest-flow (default)", file=sys.stderr)
                ctx = skill.get("content", "")
                _skill_context_cache[key] = ("pentest-flow", ctx)
                return ctx
        except Exception:
            pass
    _skill_context_cache[key] = (None, None)
    return None
