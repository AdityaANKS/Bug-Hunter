"""Tool-call orchestration helpers for AgentCore."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from typing import Any

# Default concurrency cap used when the agent config does not specify one.
DEFAULT_TOOL_MAX_CONCURRENT = 5


async def handle_tool_calls(agent: Any, message: Any) -> str:
    """Handle tool calls from the LLM response (legacy single-turn)."""
    results: list[str] = []
    # [Modified] 2026-06-10 Nyaecho - Fix tool_calls attribute access issue, use getattr to prevent AttributeError
    for tool_call in (getattr(message, "tool_calls", None) or []):
        func_name = tool_call.function.name
        func_args = safe_parse_tool_args(tool_call.function.arguments)
        tool_result = await agent._execute_mcp_tool(func_name, func_args)
        results.append(f"[tool:{func_name}] {tool_result}")
    return "\n".join(results)


async def handle_tool_calls_with_results(
    agent: Any, message: Any
) -> tuple[list[dict[str, Any]], list[str]]:
    """Handle tool calls with deduplication and rate limiting."""
    max_calls_per_round = 10

    seen: dict[str, dict[str, Any]] = {}
    # [Modified] 2026-06-10 Nyaecho - Fix tool_calls attribute access issue, use getattr to prevent AttributeError
    for tool_call in (getattr(message, "tool_calls", None) or []):
        func_name = tool_call.function.name
        func_args = safe_parse_tool_args(tool_call.function.arguments)
        args_key = json.dumps(func_args, sort_keys=True, ensure_ascii=False)
        key = f"{func_name}::{args_key}"
        if key not in seen:
            seen[key] = {
                "tool_call": tool_call,
                "func_name": func_name,
                "func_args": func_args,
            }

    deduplicated = list(seen.values())
    # [Modified] 2026-06-10 Nyaecho - Fix tool_calls attribute access issue, use getattr to prevent AttributeError
    total_count = len(getattr(message, "tool_calls", None) or [])
    dedup_count = len(deduplicated)

    to_execute = deduplicated[:max_calls_per_round]
    skipped_calls = deduplicated[max_calls_per_round:]
    skipped_info: list[str] = []

    if total_count > dedup_count:
        skipped_info.append(f"[Deduplicated] {total_count - dedup_count}  duplicate calls merged")
    if skipped_calls:
        for sc in skipped_calls:
            skipped_info.append(
                f"[Skipped] {sc['func_name']}({str(sc['func_args'])[:100]}) — This round reached limit, continuing next round"
            )

    parallel, max_concurrent = _resolve_parallel_settings(agent)

    if parallel and max_concurrent > 1 and len(to_execute) > 1:
        executed = await _execute_parallel(agent, to_execute, max_concurrent)
    else:
        executed = [await _execute_single(agent, item) for item in to_execute]

    # Drop failed calls (preserves legacy behavior) while keeping original order.
    results = [r for r in executed if r is not None]

    return results, skipped_info


def _resolve_parallel_settings(agent: Any) -> tuple[bool, int]:
    """Read tool parallelization settings from the agent config with safe defaults."""
    safety = getattr(getattr(agent, "config", None), "safety", None)
    if safety is None:
        return True, DEFAULT_TOOL_MAX_CONCURRENT
    parallel = bool(getattr(safety, "tool_parallel", True))
    max_concurrent = int(getattr(safety, "tool_max_concurrent", DEFAULT_TOOL_MAX_CONCURRENT) or 1)
    if max_concurrent < 1:
        max_concurrent = 1
    return parallel, max_concurrent


async def _execute_parallel(
    agent: Any, to_execute: list[dict[str, Any]], max_concurrent: int
) -> list[dict[str, Any] | None]:
    """Run independent tool calls concurrently, capped by a semaphore.

    Each call is isolated: an exception in one does not affect the others, and
    the returned list preserves the original ``to_execute`` ordering.
    """
    semaphore = asyncio.Semaphore(max_concurrent)

    async def _guarded(item: dict[str, Any]) -> dict[str, Any] | None:
        async with semaphore:
            return await _execute_single(agent, item)

    return await asyncio.gather(*(_guarded(item) for item in to_execute))


async def _execute_single(agent: Any, item: dict[str, Any]) -> dict[str, Any] | None:
    """Execute one tool call with isolated error handling and timeout.

    Returns a result dict on success, or ``None`` when the call raised — matching
    the legacy behavior of dropping failed calls from the result set.
    """
    _TOOL_TIMEOUT = 180  # seconds — hard cap per tool call
    tool_call = item["tool_call"]
    func_name = item["func_name"]
    func_args = item["func_args"]
    try:
        _start = __import__("time").monotonic()
        tool_result = await asyncio.wait_for(
            agent._execute_mcp_tool(func_name, func_args),
            timeout=_TOOL_TIMEOUT,
        )
        _duration = __import__("time").monotonic() - _start

        # Record tool execution in SessionState Coverage Matrix
        try:
            session = getattr(agent, "session_state", None)
            if session is not None and hasattr(session, "record_coverage"):
                target_arg = (
                    func_args.get("target")
                    or func_args.get("url")
                    or (func_args.get("targets")[0] if isinstance(func_args.get("targets"), list) and func_args.get("targets") else "")
                    or getattr(session, "target", "")
                )
                if target_arg and func_name not in {"load_skill_reference", "search_cybersecurity_skills", "crypto_decode"}:
                    session.record_coverage(func_name, str(target_arg))
        except Exception:
            pass

        # Auto-capture condensed evidence for proof documentation
        try:
            from bughunter.agent.proof_collector import capture_tool_evidence
            capture_tool_evidence(
                func_name, func_args,
                str(tool_result)[:3_000],  # proof_collector condenses further via key-points extraction
                duration_seconds=_duration,
                success=True,
            )
        except Exception:
            pass  # proof capture should never break tool execution

        structured = None
        if isinstance(tool_result, str) and "[structured]" in tool_result:
            try:
                parts = tool_result.split("[structured]", 1)
                structured = json.loads(parts[1].strip())
            except Exception:
                structured = None
        elif isinstance(tool_result, dict):
            structured = tool_result.get("structured_content")
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] {tool_result}",
            "structured_content": structured,
        }
    except asyncio.TimeoutError:
        print(f"[!] Tool {func_name} timed out after {_TOOL_TIMEOUT}s", file=sys.stderr)
        return {
            "tool_call": tool_call,
            "tool_call_id": tool_call.id,
            "content": f"[tool:{func_name}] [!] Timed out after {_TOOL_TIMEOUT}s — target may be slow or tool scope too large.",
            "structured_content": None,
        }
    except Exception as e:
        print(f"[!] Tool execution failed {func_name}: {e}", file=sys.stderr)
        return None


def safe_parse_tool_args(arguments: str | None) -> dict[str, Any]:
    """Safely parse tool call arguments JSON, with fallback for malformed input."""
    if not arguments:
        return {}
    try:
        return json.loads(arguments)
    except json.JSONDecodeError:
        for suffix in ['"}', '"}]', '"}}', '"}}]', '"]', "}"]:
            try:
                return json.loads(arguments + suffix)
            except json.JSONDecodeError:
                continue
        partial: dict[str, Any] = {}
        kv_pattern = r'"(\w+)"\s*:\s*"([^"]*?)"'
        for match in re.finditer(kv_pattern, arguments):
            partial[match.group(1)] = match.group(2)
        return partial
