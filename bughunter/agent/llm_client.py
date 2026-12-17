"""LLM client helpers for AgentCore."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re as _re
import sys
import time
from typing import Any, Optional, Protocol, runtime_checkable

from bughunter.agent.token_counter import estimate_tokens, truncate_messages
from bughunter.agent.tool_call_manager import (
    handle_tool_calls,
    handle_tool_calls_with_results,
)

_CONTEXT_USABLE_RATIO = 0.9
_FALLBACK_RETRY_THRESHOLD = 3  # retries on primary before trying fallback (429/EOL fails over immediately)
_DEFAULT_RATE_LIMIT_COOLDOWN_S = 20.0
_DEFAULT_GONE_COOLDOWN_S = 300.0
_MODEL_COOLDOWN_UNTIL: dict[tuple[str, str], float] = {}


def clear_model_cooldowns() -> None:
    """Clear all active per-model rate-limit cooldowns (useful in tests)."""
    _MODEL_COOLDOWN_UNTIL.clear()


def _cooldown_key(base_url: str, model: str) -> tuple[str, str]:
    return (str(base_url or "").rstrip("/").lower(), str(model or "").strip().lower())


def _is_model_cooled_down(base_url: str, model: str) -> bool:
    key = _cooldown_key(base_url, model)
    until = _MODEL_COOLDOWN_UNTIL.get(key)
    if until is None:
        return False
    if time.monotonic() >= until:
        _MODEL_COOLDOWN_UNTIL.pop(key, None)
        return False
    return True


def _parse_retry_after_seconds(error_text: str, *, default_s: float = _DEFAULT_RATE_LIMIT_COOLDOWN_S) -> float:
    m = _re.search(r"retry[-_\s]*(?:after|in)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds|m|min)?", error_text, _re.IGNORECASE)
    if not m:
        return default_s
    val = float(m.group(1))
    unit = (m.group(2) or "s").lower()
    if unit == "ms":
        val /= 1000.0
    elif unit in ("m", "min"):
        val *= 60.0
    return max(5.0, min(60.0, val))


def _mark_model_cooldown(base_url: str, model: str, error_text: str) -> None:
    lowered = error_text.lower()
    if any(m in lowered for m in ("410", "gone", "end of life", "decommissioned", "model not found", "no such model")):
        duration = _DEFAULT_GONE_COOLDOWN_S
    else:
        duration = _parse_retry_after_seconds(lowered)
    _MODEL_COOLDOWN_UNTIL[_cooldown_key(base_url, model)] = time.monotonic() + duration


def _fit_context_window(agent: Any, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Truncate messages to fit the configured context window (90% usable budget).

    If max_context_tokens is not configured, applies a safe default of 60k tokens
    and per-message content truncation to prevent restored sessions from hanging.
    """
    llm = getattr(agent, "config", None)
    llm = getattr(llm, "llm", None) if llm is not None else None
    max_context = getattr(llm, "max_context_tokens", None)
    if not isinstance(max_context, (int, float)) or isinstance(max_context, bool) or max_context <= 0:
        # Safe default — prevents restored sessions from sending megabytes to the API
        max_context = _DEFAULT_CONTEXT_TOKENS

    # Phase 1: Truncate individual message content to prevent single tool outputs
    # from dominating the context window (e.g., massive nmap/fetch output from
    # a previous session). System prompt is exempt.
    messages = _cap_message_content(messages)

    budget = int(max_context * _CONTEXT_USABLE_RATIO)
    current = estimate_tokens(messages)

    # Debug log — helps diagnose slow responses due to large context
    try:
        print(
            f"[context] {len(messages)} messages, ~{current} tokens "
            f"(budget {budget})",
            file=sys.stderr,
        )
    except Exception:
        pass

    if current <= budget:
        return messages

    trimmed = truncate_messages(messages, budget, preserve_system=True)
    try:
        from rich.console import Console

        Console().print(
            f"[yellow][!] Context ~ {current} tokens exceeds window budget {budget},"
            f"truncated to ~ {estimate_tokens(trimmed)} tokens ({len(trimmed)} msgs)[/yellow]"
        )
    except Exception:
        print(f"[!] Context truncation: {current} → {estimate_tokens(trimmed)} tokens (budget {budget})")
    return trimmed


# Maximum characters per message content field before summarization kicks in.
# 4000 chars ≈ 1000 tokens — focused on key findings extraction, prevents
# single tool outputs from dominating the reduced 24K context budget.
_MAX_MSG_CONTENT_CHARS = 4000
# Default context token budget when max_context_tokens is not configured.
# 24k tokens — optimized for fast API response times while retaining enough
# context for complex exploitation chains. Inspired by Decepticon's
# "fresh context per objective" pattern where each agent gets scoped context.
_DEFAULT_CONTEXT_TOKENS = 24_000

# Patterns that mark lines worth keeping during summarization
_IMPORTANT_LINE_PATTERNS = [
    _re.compile(r"(?:status|http)[:\s]*[1-5]\d{2}", _re.IGNORECASE),  # HTTP status codes
    _re.compile(r"\b(?:port|PORT)\s*\d+", _re.IGNORECASE),  # Port numbers
    _re.compile(r"\b(?:open|closed|filtered)\b", _re.IGNORECASE),  # Port states
    _re.compile(r"\b(?:vuln|vulnerability|CVE-\d{4}|exploit|injection|xss|sqli|rce|ssrf|lfi|rfi)\b", _re.IGNORECASE),
    _re.compile(r"\b(?:flag|ctf|key|secret|password|token|credential|hash)\b", _re.IGNORECASE),
    _re.compile(r"\b(?:found|discovered|detected|confirmed|verified|warning|critical|high|medium)\b", _re.IGNORECASE),
    _re.compile(r"\[(?:tool|✓|✗|!|\+|\-|DONE|finding|FINDING)[\]:]]", _re.IGNORECASE),  # Tool/finding markers
    _re.compile(r"(?:server|x-powered-by|content-type|set-cookie|authorization|www-authenticate)\s*:", _re.IGNORECASE),  # Key headers
    _re.compile(r"\b(?:nginx|apache|iis|tomcat|php|node|django|flask|spring|wordpress)\b", _re.IGNORECASE),  # Tech stack
    _re.compile(r"(?:endpoint|path|route|api|url)\s*[=:]\s*\S+", _re.IGNORECASE),  # Endpoints
    _re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),  # IP addresses
    _re.compile(r"(?:error|exception|traceback|denied|forbidden|unauthorized)", _re.IGNORECASE),  # Errors
]


def _cap_message_content(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summarize oversized message content to preserve key findings and facts.

    Instead of dumb head/tail truncation, this extracts important lines (findings,
    vulnerabilities, HTTP status codes, tool results, ports, tech stack, etc.)
    into a structured summary so the LLM retains all critical pentest intelligence.
    System messages (index 0) are exempt.
    """
    result = []
    for idx, msg in enumerate(messages):
        content = msg.get("content")
        if idx == 0 or not isinstance(content, str) or len(content) <= _MAX_MSG_CONTENT_CHARS:
            result.append(msg)
            continue

        summarized = _summarize_long_content(content)
        capped = dict(msg)
        capped["content"] = summarized
        result.append(capped)
    return result


def _summarize_long_content(content: str) -> str:
    """Extract key findings from oversized content into a structured summary.

    Strategy:
    1. Keep the first 500 chars (usually contains the command/tool name + target)
    2. Scan ALL lines and keep those matching important patterns
    3. Keep the last 500 chars (usually contains conclusions)
    4. Deduplicate and format as a structured summary
    """
    lines = content.split("\n")
    original_len = len(content)

    # 1. Header — first few lines (command/target info)
    header_chars = 0
    header_lines = []
    for line in lines:
        if header_chars >= 500:
            break
        header_lines.append(line)
        header_chars += len(line) + 1

    # 2. Extract ALL important lines from the full content
    important_lines = []
    seen_normalized = set()

    def _normalize_for_dedup(text: str) -> str:
        # Lowercase, truncate, and strip out numbers/IPs to collapse highly similar lines
        # (e.g. "PORT 80 open" vs "PORT 81 open")
        text = text.lower()[:80]
        text = _re.sub(r'\d+', 'N', text)
        return text

    for line in lines:
        stripped = line.strip()
        if not stripped or len(stripped) < 5:
            continue
        # Check against all important patterns
        for pattern in _IMPORTANT_LINE_PATTERNS:
            if pattern.search(stripped):
                norm_key = _normalize_for_dedup(stripped)
                if norm_key not in seen_normalized:
                    seen_normalized.add(norm_key)
                    # Cap individual lines at 300 chars
                    important_lines.append(stripped[:300])
                break

    # 3. Tail — last few lines (conclusions/summary)
    tail_chars = 0
    tail_lines = []
    for line in reversed(lines):
        if tail_chars >= 500:
            break
        tail_lines.insert(0, line)
        tail_chars += len(line) + 1

    # 4. Build structured summary
    parts = []
    parts.append("\n".join(header_lines))

    if important_lines:
        # Cap at 40 most important lines to stay within budget
        capped_important = important_lines[:40]
        parts.append(
            f"\n--- Key findings extracted from {original_len} chars ({len(lines)} lines) ---\n"
            + "\n".join(f"• {line}" for line in capped_important)
        )
        if len(important_lines) > 40:
            parts.append(f"  ... and {len(important_lines) - 40} more findings")
    else:
        parts.append(f"\n--- [summarized: {original_len} chars, no key findings extracted] ---")

    parts.append("\n--- End of content ---\n" + "\n".join(tail_lines))

    summary = "\n".join(parts)

    # Safety: if summary is still too long, hard-truncate
    if len(summary) > _MAX_MSG_CONTENT_CHARS:
        summary = summary[:_MAX_MSG_CONTENT_CHARS] + "\n... [hard truncated]"

    return summary



def extract_response(message: Any) -> str:
    """Extract the actual response text from an LLM message.

    Handles:
    1. Normal content (no thinking)
    2. Content with inline <thinking> tags (open/closed)
    3. Separate reasoning_content field (DeepSeek R1, etc.)
    """
    content = message.content or ""
    reasoning = getattr(message, "reasoning_content", None) or ""
    if reasoning and not content:
        content = f"<thinking>\n{reasoning}\n</thinking>\n"
    elif reasoning and content:
        content = f"<thinking>\n{reasoning}\n</thinking>\n{content}"
    return content


def _is_rate_limit_or_unavailable_error(error_text: str) -> bool:
    """Return True for 429 rate-limit, 502/503/504 overload, or gone/model-unavailable errors."""
    markers = (
        "429",
        "rate limit",
        "rate_limit",
        "too many requests",
        "quota",
        "capacity",
        "overloaded",
        "max_wait_ms",
        "502",
        "503",
        "504",
        "service unavailable",
        "410",
        "gone",
        "end of life",
        "decommissioned",
        "model not found",
        "no such model",
    )
    return any(m in error_text for m in markers)


def _is_non_retriable_llm_error(error_text: str) -> bool:
    """Return True for configuration/auth errors that should fail fast."""
    hard_fail_markers = [
        "bad_request_error",
        "incorrect api key",
        "invalid api key",
        "invalid chat setting",
        "invalid function arguments json string",
        "tool_call_id",
        "authentication",
        "unauthorized",
        "permission denied",
        "invalid_request_error",
        "unsupported parameter",
    ]
    return any(marker in error_text for marker in hard_fail_markers)


def _is_fallback_eligible_error(error_text: str) -> bool:
    """Return True for errors that warrant trying a fallback provider.

    Rate limits, timeouts, model unavailability, and server errors.
    Auth errors are excluded (they'd fail on fallback too if misconfigured).
    """
    fallback_markers = [
        "rate limit",
        "rate_limit",
        "too many requests",
        "429",
        "410",
        "gone",
        "end of life",
        "decommissioned",
        "timeout",
        "timed out",
        "server error",
        "502",
        "503",
        "504",
        "service unavailable",
        "model not found",
        "no such model",
        "overloaded",
        "capacity",
        "connection error",
        "connection reset",
    ]
    return any(marker in error_text for marker in fallback_markers)


def _is_openai_reasoning_model(provider: str, model: str) -> bool:
    """Return True for OpenAI models that use the newer reasoning parameter set."""
    if provider.lower() != "openai":
        return False
    normalized = model.lower()
    return normalized.startswith(("o1", "o3", "o4", "gpt-5"))


def _supports_reasoning_effort(provider: str, model: str, entry: Any = None) -> bool:
    """Return True when the target model accepts ``reasoning_effort``."""
    if _is_openai_reasoning_model(provider, model):
        return True
    if entry is not None and getattr(entry, "reasoning_effort", ""):
        return True
    normalized = model.lower()
    return any(k in normalized for k in ("kimi-k3", "kimi-k2.5"))


def _is_nemotron_thinking_model(provider: str, model: str) -> bool:
    """Return True for NVIDIA Nemotron models supporting chat_template_kwargs."""
    normalized = model.lower()
    return "nemotron-3.5-bolt" in normalized or (
        provider.lower() == "nvidia" and "nemotron" in normalized and "70b" not in normalized
    )


def _resolve_model_entry(agent: Any, model: str, provider: str = "") -> Any:
    """Look up matching ModelPoolEntry for (provider, model) if configured."""
    llm = getattr(getattr(agent, "config", None), "llm", None)
    pool = getattr(llm, "model_pool", None) or []
    target_model = str(model or "").strip().lower()
    target_provider = str(provider or getattr(llm, "provider", "") or "").strip().lower()
    for entry in pool:
        if str(getattr(entry, "model", "")).strip().lower() != target_model:
            continue
        entry_prov = str(getattr(entry, "provider", "")).strip().lower()
        if not target_provider or not entry_prov or entry_prov == target_provider:
            return entry
    return None


def _apply_provider_model_params(
    kwargs: dict[str, Any],
    *,
    llm: Any,
    provider: str,
    model: str,
    entry: Any = None,
    has_tools: bool = False,
    force_disable_thinking: bool = False,
) -> dict[str, Any]:
    """Attach or strip provider/model-specific params (reasoning_effort, parallel_tool_calls, extra_body)."""
    if _supports_reasoning_effort(provider, model, entry):
        effort = (
            (getattr(entry, "reasoning_effort", "") if entry is not None else "")
            or getattr(llm, "reasoning_effort", None)
        )
        if effort:
            kwargs["reasoning_effort"] = effort
        else:
            kwargs.pop("reasoning_effort", None)
    else:
        kwargs.pop("reasoning_effort", None)

    parallel_tc = getattr(entry, "parallel_tool_calls", None) if entry is not None else None
    if parallel_tc is None and "nemotron-3.5-bolt" in model.lower():
        parallel_tc = True
    if has_tools and parallel_tc is not None:
        kwargs["parallel_tool_calls"] = bool(parallel_tc)
    else:
        kwargs.pop("parallel_tool_calls", None)

    entry_extra = getattr(entry, "extra_body", None) if entry is not None else None
    if isinstance(entry_extra, dict) and entry_extra:
        extra_copy = {
            k: (dict(v) if isinstance(v, dict) else v)
            for k, v in entry_extra.items()
        }
        if force_disable_thinking and isinstance(extra_copy.get("chat_template_kwargs"), dict):
            extra_copy["chat_template_kwargs"]["enable_thinking"] = False
        kwargs["extra_body"] = extra_copy
    elif _is_nemotron_thinking_model(provider, model):
        kwargs["extra_body"] = {
            "chat_template_kwargs": {"enable_thinking": not force_disable_thinking}
        }
    else:
        kwargs.pop("extra_body", None)

    return kwargs


def build_chat_completion_kwargs(
    agent: Any,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> dict[str, Any]:
    """Build provider-compatible Chat Completions kwargs.

    OpenAI reasoning/GPT-5 models reject the legacy max_tokens field and expect
    max_completion_tokens instead. Kimi K3.1+ and Nemotron 3.5 Bolt on NVIDIA NIM
    receive their tuned ``reasoning_effort``, ``parallel_tool_calls``, and
    ``extra_body.chat_template_kwargs`` parameters automatically.
    """
    llm = agent.config.llm
    provider = str(getattr(llm, "provider", "") or "").lower()
    model = str(getattr(llm, "model", "") or "")
    token_limit = max_tokens if max_tokens is not None else getattr(llm, "max_tokens", None)
    temp = temperature if temperature is not None else getattr(llm, "temperature", None)
    uses_reasoning_params = _is_openai_reasoning_model(provider, model)
    entry = _resolve_model_entry(agent, model, provider)

    tee = getattr(llm, "tee", None)
    if tee and getattr(tee, "anonymize_sensitive_data", False):
        from bughunter.agent.tee_privacy import sanitize_prompt

        sanitized_messages = []
        for msg in messages:
            msg_copy = dict(msg)
            content = msg_copy.get("content")
            if isinstance(content, str):
                msg_copy["content"] = sanitize_prompt(content)
            sanitized_messages.append(msg_copy)
        messages = sanitized_messages

    kwargs: dict[str, Any] = {
        "model": model,
        "messages": messages,
    }
    if token_limit is not None:
        if uses_reasoning_params:
            kwargs["max_completion_tokens"] = token_limit
        else:
            kwargs["max_tokens"] = token_limit
    if temp is not None and not uses_reasoning_params:
        kwargs["temperature"] = temp
    if tools:
        kwargs["tools"] = tools
    _apply_provider_model_params(
        kwargs,
        llm=llm,
        provider=provider,
        model=model,
        entry=entry,
        has_tools=bool(tools),
    )
    return kwargs


async def _call_with_persistent_retries(
    agent: Any, request_fn, stage_label: str, base_kwargs: Optional[dict[str, Any]] = None
) -> tuple[Any, int]:
    """Keep retrying retriable LLM calls until success or manual interruption.

    On 429 rate limits or unavailable/EOL models (410/404), puts the failing
    (base_url, model) on cooldown and fails over immediately to healthy models in
    the pool / fallback providers without wasting 15s sleeping on the same model.
    On transient connection/server glitches, retries up to
    _FALLBACK_RETRY_THRESHOLD before failing over.

    Returns:
        (response, retry_attempts)
    """
    from bughunter.config.settings import make_openai_client

    loop = asyncio.get_running_loop()
    retry_attempts = 0
    error_text = ""

    llm_cfg = getattr(getattr(agent, "config", None), "llm", None)
    primary_model = getattr(llm_cfg, "model", "") if llm_cfg is not None else ""
    primary_base_url = getattr(llm_cfg, "base_url", "") if llm_cfg is not None else ""
    primary_provider = getattr(llm_cfg, "provider", "") if llm_cfg is not None else ""

    async def _try_pool_and_fallbacks(err_msg: str) -> Any:
        model_pool = (
            (getattr(llm_cfg, "model_pool", None) if llm_cfg is not None else None)
            or getattr(agent, "_parent_fallback_pool", None)
            or []
        )
        ordered_pool = list(model_pool)
        # Prioritize non-cooled entries; on 429 also prefer different endpoints/providers first
        primary_base_norm = str(primary_base_url or "").rstrip("/").lower()
        ordered_pool.sort(
            key=lambda p: (
                1 if _is_model_cooled_down(p.base_url, p.model) else 0,
                0
                if ("429" in err_msg or "rate" in err_msg)
                and (
                    str(p.base_url or "").rstrip("/").lower() != primary_base_norm
                    or p.provider != primary_provider
                )
                else 1,
                p.tier,
            )
        )

        for pool_entry in ordered_pool:
            if not pool_entry.enabled:
                continue
            if (
                pool_entry.model == primary_model
                and str(pool_entry.base_url or "").rstrip("/").lower()
                == str(primary_base_url or "").rstrip("/").lower()
            ):
                continue
            if _is_model_cooled_down(pool_entry.base_url, pool_entry.model):
                continue
            api_key = os.environ.get(pool_entry.api_key_env, "") if pool_entry.api_key_env else ""
            if not api_key:
                continue
            print(
                f"[*] Pool failover → {pool_entry.name} (tier {pool_entry.tier}, {pool_entry.role})",
                file=sys.stdout,
                flush=True,
            )
            try:
                pool_client = make_openai_client(
                    api_key=api_key,
                    base_url=pool_entry.base_url,
                    llm_config=llm_cfg,
                )
                pool_kwargs = _build_fallback_kwargs(
                    agent,
                    pool_entry.model,
                    base_kwargs=base_kwargs,
                    provider=pool_entry.provider,
                    entry=pool_entry,
                )

                try:
                    pool_response = await loop.run_in_executor(
                        None,
                        lambda c=pool_client, k=pool_kwargs: c.chat.completions.create(**k),
                    )
                except Exception as inner_exc:
                    inner_lower = str(inner_exc).lower()
                    if (
                        "tool" in inner_lower
                        or "function" in inner_lower
                        or "parallel_tool_calls" in inner_lower
                    ):
                        kwargs_no_tools = dict(pool_kwargs)
                        kwargs_no_tools.pop("parallel_tool_calls", None)
                        if "parallel_tool_calls" not in inner_lower:
                            kwargs_no_tools.pop("tools", None)
                        pool_response = await loop.run_in_executor(
                            None,
                            lambda c=pool_client, k=kwargs_no_tools: c.chat.completions.create(**k),
                        )
                    else:
                        raise inner_exc

                if pool_response is not None and getattr(pool_response, "choices", None):
                    print(
                        f"[+] Pool model {pool_entry.name} succeeded!",
                        file=sys.stdout,
                        flush=True,
                    )
                    return pool_response
            except asyncio.CancelledError:
                raise
            except KeyboardInterrupt:
                raise
            except Exception as pool_exc:
                pool_err = str(pool_exc).lower()
                if _is_rate_limit_or_unavailable_error(pool_err):
                    _mark_model_cooldown(pool_entry.base_url, pool_entry.model, pool_err)
                print(
                    f"[!] Pool model {pool_entry.name} failed: {pool_exc}",
                    file=sys.stdout,
                    flush=True,
                )
                continue

        # Legacy fallback providers
        fallback_providers = (
            (getattr(llm_cfg, "fallback_providers", None) if llm_cfg is not None else None)
            or getattr(agent, "_parent_fallback_providers", None)
            or []
        )
        if fallback_providers:
            for fb in fallback_providers:
                all_keys = [fb.api_key] + list(fb.api_keys or [])
                fb_model = fb.model or primary_model
                if _is_model_cooled_down(fb.base_url, fb_model):
                    continue

                for key_idx, api_key in enumerate(all_keys):
                    if not api_key:
                        continue
                    key_label = f"key #{key_idx + 1}" if len(all_keys) > 1 else "key"
                    print(
                        f"[*] Switching to fallback provider: {fb.name} ({key_label}), model: {fb_model}",
                        file=sys.stdout,
                        flush=True,
                    )
                    try:
                        fb_client = make_openai_client(
                            api_key=api_key,
                            base_url=fb.base_url,
                            llm_config=llm_cfg,
                        )
                        fb_kwargs = _build_fallback_kwargs(
                            agent,
                            fb_model,
                            base_kwargs=base_kwargs,
                            provider=fb.name,
                        )
                        fb_response = await loop.run_in_executor(
                            None,
                            lambda c=fb_client, k=fb_kwargs: c.chat.completions.create(**k),
                        )
                        if fb_response is not None and getattr(fb_response, "choices", None):
                            print(
                                f"[+] Fallback provider {fb.name} succeeded!",
                                file=sys.stdout,
                                flush=True,
                            )
                            return fb_response
                    except asyncio.CancelledError:
                        raise
                    except KeyboardInterrupt:
                        raise
                    except Exception as fb_exc:
                        fb_err = str(fb_exc).lower()
                        if _is_rate_limit_or_unavailable_error(fb_err):
                            _mark_model_cooldown(fb.base_url, fb_model, fb_err)
                        print(
                            f"[!] Fallback provider {fb.name} ({key_label}) failed: {fb_exc}",
                            file=sys.stdout,
                            flush=True,
                        )
                        continue
        return None

    # Fast path: if primary is currently cooled down from a recent 429/410, route directly to healthy pool model
    if base_kwargs is not None and primary_model and _is_model_cooled_down(primary_base_url, primary_model):
        fast_resp = await _try_pool_and_fallbacks("429 cooldown")
        if fast_resp is not None:
            return fast_resp, 0

    while True:
        immediate_failover = False
        try:
            maybe_response = loop.run_in_executor(None, request_fn)
            response = await maybe_response if inspect.isawaitable(maybe_response) else maybe_response
            if response is not None and (
                getattr(response, "choices", None)
                or hasattr(response, "__iter__")
                or hasattr(response, "__aiter__")
            ):
                return response, retry_attempts

            retry_attempts += 1
            print(
                f"[!] {stage_label} LLM API abnormal response, retry #{retry_attempts} in 2s...",
                file=sys.stdout,
                flush=True,
            )
            await asyncio.sleep(2)
        except asyncio.CancelledError:
            raise
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            error_text = str(exc).lower()
            if _is_non_retriable_llm_error(error_text):
                raise

            retry_attempts += 1
            if _is_rate_limit_or_unavailable_error(error_text):
                if primary_model:
                    _mark_model_cooldown(primary_base_url, primary_model, error_text)
                immediate_failover = True
                print(
                    f"[!] {stage_label} LLM rate-limited/unavailable ({exc}), failing over immediately...",
                    file=sys.stdout,
                    flush=True,
                )
            else:
                backoff = min(4.0, 0.75 * (2 ** min(retry_attempts - 1, 3)))
                print(
                    f"[!] {stage_label} LLM connection error, retry #{retry_attempts} in {backoff:.1f}s... ({exc})",
                    file=sys.stdout,
                    flush=True,
                )
                await asyncio.sleep(backoff)

        # ── Fallback: model pool + legacy fallback providers ────────
        if immediate_failover or retry_attempts >= _FALLBACK_RETRY_THRESHOLD:
            fb_response = await _try_pool_and_fallbacks(error_text)
            if fb_response is not None:
                return fb_response, retry_attempts

            # If primary failed with model-not-found / gone and NO pool/fallback succeeded, don't hang forever
            if any(m in error_text for m in ("model not found", "no such model", "410", "end of life")):
                raise RuntimeError(f"Primary model unavailable and all fallbacks failed: {error_text}")

            print(
                "[!] All pool models and fallback providers exhausted, resuming primary retries...",
                file=sys.stdout,
                flush=True,
            )
            if immediate_failover:
                await asyncio.sleep(min(10.0, _parse_retry_after_seconds(error_text, default_s=5.0)))


def _build_fallback_kwargs(
    agent: Any,
    model: str,
    base_kwargs: Optional[dict[str, Any]] = None,
    provider: str = "",
    entry: Any = None,
) -> dict[str, Any]:
    """Build chat completion kwargs for a fallback provider call.

    Preserves the full messages, system prompt, and tools from base_kwargs when available,
    while adapting reasoning_effort, parallel_tool_calls, extra_body, and max_tokens for
    the target model.
    """
    llm = getattr(agent, "config", None)
    llm = getattr(llm, "llm", None) if llm is not None else None
    target_provider = provider or str(getattr(llm, "provider", "") or "")
    uses_reasoning_params = _is_openai_reasoning_model(target_provider, model)
    target_entry = entry if entry is not None else _resolve_model_entry(agent, model, target_provider)

    if base_kwargs is not None:
        kwargs = dict(base_kwargs)
        kwargs["model"] = model
        kwargs.pop("stream", None)
        if not uses_reasoning_params:
            if "max_completion_tokens" in kwargs:
                max_comp = kwargs.pop("max_completion_tokens")
                kwargs.setdefault("max_tokens", max_comp)
            if "temperature" not in kwargs and llm is not None:
                temp = getattr(llm, "temperature", None)
                if isinstance(temp, (int, float)) and not isinstance(temp, bool):
                    kwargs["temperature"] = temp
        else:
            if "max_tokens" in kwargs and "max_completion_tokens" not in kwargs:
                kwargs["max_completion_tokens"] = kwargs.pop("max_tokens")
            kwargs.pop("temperature", None)
        _apply_provider_model_params(
            kwargs,
            llm=llm,
            provider=target_provider,
            model=model,
            entry=target_entry,
            has_tools=bool(kwargs.get("tools")),
        )
        return kwargs

    messages = [{"role": "system", "content": getattr(agent, "_last_system_prompt", "You are a helpful assistant.")}]
    messages.extend(agent.context.get_messages())
    messages = _fit_context_window(agent, messages)

    kwargs: dict[str, Any] = {
        "model": model,
        "messages": messages,
    }
    max_tokens = getattr(llm, "max_tokens", None) if llm else None
    temp = getattr(llm, "temperature", None) if llm else None
    if max_tokens is not None:
        if uses_reasoning_params:
            kwargs["max_completion_tokens"] = max_tokens
        else:
            kwargs["max_tokens"] = max_tokens
    if (
        temp is not None
        and not uses_reasoning_params
        and isinstance(temp, (int, float))
        and not isinstance(temp, bool)
    ):
        kwargs["temperature"] = temp

    tools = agent._build_openai_tools()
    if tools:
        kwargs["tools"] = tools
    _apply_provider_model_params(
        kwargs,
        llm=llm,
        provider=target_provider,
        model=model,
        entry=target_entry,
        has_tools=bool(tools),
    )
    return kwargs


def _prepend_retry_notice(text: str, retry_attempts: int) -> str:
    """Annotate a successful response if retries happened within the same round."""
    if retry_attempts <= 0:
        return text
    return f"[LLM recovered] This round recovered after {retry_attempts} reconnection(s).\n{text}"


def _format_tool_results_fallback(
    tool_results: list[dict[str, Any]], skipped_info: list[str]
) -> str:
    """Build a plain-text fallback summary when provider tool-summary format is incompatible."""
    parts = ["[tool results processed] Provider incompatible with standard tool summary, degraded to plain text:"]
    for item in tool_results:
        content = item.get("content", "") if isinstance(item, dict) else str(item)
        if len(content) > 800:
            content = content[:400] + "\n...[truncated]...\n" + content[-400:]
        parts.append(content)
    if skipped_info:
        parts.append("⚠️ Skipped this round: " + "; ".join(skipped_info))
    return "\n".join(parts)


async def call_llm(
    agent: Any,
    system_prompt: str,
    *,
    stream_sink: Optional["StreamSink"] = None,
) -> str:
    """Call the LLM with the current context and system prompt (single turn)."""
    if stream_sink is not None:
        return await call_llm_stream(agent, system_prompt, stream_sink)

    client = agent._get_client()

    messages = build_scoped_context(agent, system_prompt, "")
    tools = agent._build_openai_tools()

    kwargs = build_chat_completion_kwargs(agent, messages, tools)

    response, retry_attempts = await _call_with_persistent_retries(
        agent,
        lambda: client.chat.completions.create(**kwargs),
        "Single-turn",
        base_kwargs=kwargs,
    )

    choice = response.choices[0]
    if choice.message.tool_calls:
        return _prepend_retry_notice(await handle_tool_calls(agent, choice.message), retry_attempts)
    return _prepend_retry_notice(extract_response(choice.message), retry_attempts)


async def call_llm_fast(
    agent: Any,
    prompt: str,
    *,
    max_tokens: int = 2048,
    temperature: float = 0.0,
) -> str:
    """Call a FAST-tier model for lightweight tasks.

    Used for tasks that don't need heavy reasoning:
    - Nmap XML parsing and structured extraction
    - Tool output summarization / compression
    - Finding deduplication
    - Target state extraction

    Falls back to primary model if no FAST tier model is available.

    Inspired by Decepticon's tiered model routing where recon/parsing
    tasks use cheap/fast models while exploitation uses powerful ones.
    """
    from bughunter.config.schema import ModelTier
    from bughunter.config.settings import make_openai_client_for_tier

    loop = asyncio.get_running_loop()

    # Try to get a FAST tier client
    tier_result = make_openai_client_for_tier(agent.config, ModelTier.FAST)
    if tier_result is not None:
        client, model_id = tier_result
        print(
            f"[context] Using FAST tier model: {model_id}",
            file=sys.stderr,
        )
    else:
        # Fallback to primary model
        client = agent._get_client()
        model_id = agent.config.llm.model

    messages = [
        {"role": "system", "content": "Extract and summarize key findings concisely. Output only the requested answer."},
        {"role": "user", "content": prompt},
    ]

    llm_cfg = getattr(getattr(agent, "config", None), "llm", None)
    fast_entry = _resolve_model_entry(agent, model_id)
    fast_provider = str(getattr(fast_entry, "provider", "") or getattr(llm_cfg, "provider", "") or "")
    kwargs: dict[str, Any] = {
        "model": model_id,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    _apply_provider_model_params(
        kwargs,
        llm=llm_cfg,
        provider=fast_provider,
        model=model_id,
        entry=fast_entry,
        has_tools=False,
        force_disable_thinking=True,
    )

    try:
        response = await loop.run_in_executor(
            None,
            lambda: client.chat.completions.create(**kwargs),
        )
        if response and response.choices:
            return extract_response(response.choices[0].message)
    except Exception as exc:
        print(
            f"[!] FAST tier call failed, falling back: {exc}",
            file=sys.stderr,
        )

    # Fallback: use primary model with clean provider params
    client = agent._get_client()
    primary_model = getattr(llm_cfg, "model", model_id) if llm_cfg is not None else model_id
    primary_provider = str(getattr(llm_cfg, "provider", "") or "")
    primary_kwargs: dict[str, Any] = {
        "model": primary_model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    _apply_provider_model_params(
        primary_kwargs,
        llm=llm_cfg,
        provider=primary_provider,
        model=primary_model,
        entry=_resolve_model_entry(agent, primary_model, primary_provider),
        has_tools=False,
        force_disable_thinking=True,
    )
    try:
        response = await loop.run_in_executor(
            None,
            lambda: client.chat.completions.create(**primary_kwargs),
        )
        if response and response.choices:
            return extract_response(response.choices[0].message)
    except Exception:
        pass

    return ""


async def call_llm_auto(
    agent: Any,
    system_prompt: str,
    round_context: str,
    *,
    stream_sink: Optional["StreamSink"] = None,
) -> str:
    """Call the LLM in auto-pentest mode with round context appended."""
    if stream_sink is not None:
        return await call_llm_auto_stream(agent, system_prompt, round_context, stream_sink)

    client = agent._get_client()

    # Use scoped context instead of full history (Decepticon-inspired optimization)
    messages = build_scoped_context(agent, system_prompt, round_context)
    tools = agent._build_openai_tools()

    kwargs = build_chat_completion_kwargs(agent, messages, tools)

    response, retry_attempts = await _call_with_persistent_retries(
        agent,
        lambda: client.chat.completions.create(**kwargs),
        "Auto-loop",
        base_kwargs=kwargs,
    )
    from bughunter.agent.pricing import record_llm_usage

    record_llm_usage(agent, response)

    choice = response.choices[0]
    if choice.message.tool_calls:
        tool_results, skipped_info = await handle_tool_calls_with_results(agent, choice.message)

        executed_tcs = []
        for tc in tool_results:
            if not isinstance(tc, dict) or "tool_call" not in tc:
                import sys

                print(f"[!] Skipped malformed ToolResult: {type(tc).__name__} {str(tc)[:100]}", file=sys.stderr)
                continue
            executed_tcs.append(tc["tool_call"])

        assistant_msg = {
            "role": "assistant",
            "content": choice.message.content or "",
            "tool_calls": [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.function.name,
                        "arguments": tc.function.arguments,
                    },
                }
                for tc in executed_tcs
            ],
        }
        messages.append(assistant_msg)

        for tool_result in tool_results:
            if isinstance(tool_result, dict) and "tool_call_id" in tool_result:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_result["tool_call_id"],
                        "content": tool_result.get("content", ""),
                    }
                )

        tool_summary_parts = []
        for tc in executed_tcs:
            try:
                args_str = str(tc.function.arguments)[:200]
            except Exception:
                args_str = "<unreadable>"
            tool_summary_parts.append(f"Called tool: {tc.function.name}({args_str})")
        for tr in tool_results:
            content = tr.get("content", "") if isinstance(tr, dict) else str(tr)
            if len(content) > 1000:
                content = content[:500] + "\n...[truncated]...\n" + content[-500:]
            tool_summary_parts.append(f"ToolResult: {content}")
            if (
                isinstance(tr, dict)
                and isinstance(tr.get("structured_content"), dict)
                and tr["structured_content"]
            ):
                structured = json.dumps(tr["structured_content"], ensure_ascii=False)
                if len(structured) > 1000:
                    structured = structured[:500] + "\n...[truncated]...\n" + structured[-500:]
                tool_summary_parts.append(f"Structured result: {structured}")
        if skipped_info:
            tool_summary_parts.append(f"⚠️ Skipped this round: {'; '.join(skipped_info)}")

        try:
            kwargs["messages"] = _fit_context_window(agent, messages)

            # ── Multi-round continuation: handle tool calls from the 2nd+ round ──
            _MAX_CONTINUATION_ROUNDS = 3
            total_retries = retry_attempts

            for _cont_round in range(_MAX_CONTINUATION_ROUNDS):
                response2, rr = await _call_with_persistent_retries(
                    agent,
                    lambda: client.chat.completions.create(**kwargs),
                    "Tool-summary" if _cont_round == 0 else f"Continue-{_cont_round}",
                )
                record_llm_usage(agent, response2)
                total_retries += rr
                choice2 = response2.choices[0]

                # If no tool calls, we're done — return the text
                if not choice2.message.tool_calls:
                    final_text = extract_response(choice2.message)
                    return _prepend_retry_notice(final_text, total_retries)

                # Model wants more tool calls — execute them and loop
                tr2, skip2 = await handle_tool_calls_with_results(agent, choice2.message)

                executed_tcs2 = []
                for tc in tr2:
                    if isinstance(tc, dict) and "tool_call" in tc:
                        executed_tcs2.append(tc["tool_call"])

                asst2 = {
                    "role": "assistant",
                    "content": choice2.message.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in executed_tcs2
                    ],
                }
                messages.append(asst2)
                for tr_item in tr2:
                    if isinstance(tr_item, dict) and "tool_call_id" in tr_item:
                        messages.append({
                            "role": "tool",
                            "tool_call_id": tr_item["tool_call_id"],
                            "content": tr_item.get("content", ""),
                        })
                kwargs["messages"] = _fit_context_window(agent, messages)

            # Fallback: if we exhausted continuation rounds, get final summary
            no_tools_kwargs = dict(kwargs)
            no_tools_kwargs.pop("tools", None)
            no_tools_kwargs.pop("tool_choice", None)
            response_final, rr = await _call_with_persistent_retries(
                agent,
                lambda: client.chat.completions.create(**no_tools_kwargs),
                "Final-summary",
                base_kwargs=no_tools_kwargs,
            )
            total_retries += rr
            final_text = extract_response(response_final.choices[0].message)
            return _prepend_retry_notice(final_text, total_retries)

        except Exception as e2:
            error_text = str(e2).lower()
            if _is_non_retriable_llm_error(error_text):
                fallback = _format_tool_results_fallback(tool_results, skipped_info)
                return fallback
            return f"[tool results processed] Follow-up analysis error: {e2}"

    return _prepend_retry_notice(extract_response(choice.message), retry_attempts)


# === Stream LLM Call Helpers ===


class _AsyncIterWrapper:
    """Wrap sync iterable as async iterable for unified async-for usage.

    OpenAI sync client returns a sync Stream (needs wrapping for async-for).
    Test mock / async client returns an async Stream (used directly).
    """

    _SENTINEL = object()

    def __init__(self, iterable):
        self._iter = iter(iterable)

    def __aiter__(self):
        return self

    @staticmethod
    def _next_safe(it):
        try:
            return next(it)
        except StopIteration:
            return _AsyncIterWrapper._SENTINEL

    async def __anext__(self):
        val = await asyncio.to_thread(self._next_safe, self._iter)
        if val is self._SENTINEL:
            raise StopAsyncIteration
        return val


def _ensure_async_iter(response):
    """Return an async-iterable, compatible with both sync and async Streams.

    Check order:
    1. If response is a non-streaming ChatCompletion object (has choices list), return None.
    2. Check async-iterable -> sync-iterable -> non-iterable returns None.
    """
    if hasattr(response, "choices") and isinstance(getattr(response, "choices", None), list):
        return None
    if hasattr(response, "__aiter__"):
        return response
    if hasattr(response, "__iter__"):
        return _AsyncIterWrapper(response)
    return None


def _collect_tool_call_deltas(delta: Any, tool_calls_chunks: list[dict]) -> None:
    """Extract tool_call fragments from a single streaming delta, append to accumulator.

    Handles cross-provider differences:
    - Some providers send only the id in the first fragment (function field is None)
    - Some providers deliver name and arguments in separate fragments
    - index may be missing or None (falls back to 0)
    - tc_delta itself may be None
    """
    tc = getattr(delta, "tool_calls", None)
    if not tc:
        return
    for tc_delta in tc:
        if tc_delta is None:
            continue
        # function field may be None in the first fragment that only contains the id
        func = getattr(tc_delta, "function", None)
        if func is not None:
            name = getattr(func, "name", None) or ""
            arguments = getattr(func, "arguments", None) or ""
        else:
            name = ""
            arguments = ""
        index = getattr(tc_delta, "index", None)
        if index is None:
            index = 0
        tool_calls_chunks.append({
            "index": index,
            "id": getattr(tc_delta, "id", None) or "",
            "function": {"name": name, "arguments": arguments},
        })


def _validate_tool_call(tool_call: Any) -> bool:
    """Validate that an assembled tool_call is complete and usable.

    Requirements:
    - id is non-empty (some providers only emit it in the first fragment)
    - function.name is non-empty
    - arguments is valid JSON or an empty string (stream interruption can produce truncated JSON)
    """
    tc_id = getattr(tool_call, "id", None)
    if not tc_id:
        return False
    func = getattr(tool_call, "function", None)
    if func is None or not getattr(func, "name", None):
        return False
    arguments = getattr(func, "arguments", None)
    if arguments in (None, ""):
        return True
    try:
        json.loads(arguments)
        return True
    except (json.JSONDecodeError, TypeError):
        return False


def _build_tool_call(tc_id: str, name: str, arguments: str) -> Any:
    """Construct a tool_call object.

    Prefers the official OpenAI pydantic types (production path); falls back to
    lightweight equivalent objects (exposing .id/.type/.function.name/.function.arguments)
    so assembly logic can be tested without the openai package installed.
    """
    try:
        from openai.types.chat.chat_completion_message_tool_call import (
            ChatCompletionMessageToolCall,
            Function,
        )

        return ChatCompletionMessageToolCall(
            id=tc_id,
            type="function",
            function=Function(name=name, arguments=arguments),
        )
    except Exception:
        func = type("Function", (), {"name": name, "arguments": arguments})()
        return type("ToolCall", (), {"id": tc_id, "type": "function", "function": func})()


def _assemble_tool_calls(tool_calls_chunks: list[dict]) -> list[Any]:
    """Assemble accumulated streaming fragments into complete tool_call objects by index.

    Concatenates id/name/arguments from fragments arriving across multiple chunks, aligned by index.
    Validates each assembled call, discarding those with missing id, missing name, or incomplete JSON args.
    """
    if not tool_calls_chunks:
        return []

    # Align and concatenate by index (dict preserves first-seen order)
    tc_by_index: dict[int, dict] = {}
    for tc_chunk in tool_calls_chunks:
        idx = tc_chunk["index"]
        if idx not in tc_by_index:
            tc_by_index[idx] = {"id": "", "function": {"name": "", "arguments": ""}}
        tc_by_index[idx]["id"] += tc_chunk["id"]
        tc_by_index[idx]["function"]["name"] += tc_chunk["function"]["name"]
        tc_by_index[idx]["function"]["arguments"] += tc_chunk["function"]["arguments"]

    tool_calls: list[Any] = []
    for tc_data in tc_by_index.values():
        candidate = _build_tool_call(
            tc_data["id"],
            tc_data["function"]["name"],
            tc_data["function"]["arguments"],
        )
        if not _validate_tool_call(candidate):
            print(
                f"[!] Discarded incomplete streaming tool_call: id={tc_data['id']!r} "
                f"name={tc_data['function']['name']!r} "
                f"args={tc_data['function']['arguments'][:80]!r}",
                file=sys.stderr,
                flush=True,
            )
            continue
        tool_calls.append(candidate)

    return tool_calls


async def call_llm_stream(
    agent: Any,
    system_prompt: str,
    stream_sink: Optional["StreamSink"] = None,
) -> str:
    """Call the LLM with streaming output.

    Args:
        agent: AgentCore instance
        system_prompt: System prompt
        stream_sink: Output sink for streaming (None = silent)

    Returns:
        Full response text (same as non-streaming version)
    """
    if stream_sink is None:
        stream_sink = _NullSink()

    client = agent._get_client()

    messages = build_scoped_context(agent, system_prompt, "")
    tools = agent._build_openai_tools()

    kwargs = build_chat_completion_kwargs(agent, messages, tools)

    try:
        stream_sink.on_status("Thinking...")
        response, _ = await _call_with_persistent_retries(
            agent,
            lambda: client.chat.completions.create(**kwargs, stream=True),
            "Single-turn-stream",
            base_kwargs=kwargs,
        )

        full_text = ""
        reasoning_buffer = ""
        tool_calls_chunks: list[dict] = []

        # Auto-adapt sync/async Stream (sync Stream wrapped with _AsyncIterWrapper)
        _stream = _ensure_async_iter(response)
        if _stream is None:
            if hasattr(response, "choices") and response.choices:
                msg = response.choices[0].message
                tool_calls = getattr(msg, "tool_calls", None)
                if tool_calls:
                    for tc in tool_calls:
                        func = getattr(tc, "function", None)
                        func_name = getattr(func, "name", "") or "" if func is not None else ""
                        func_args = getattr(func, "arguments", "") or "" if func is not None else ""
                        stream_sink.on_tool_call(func_name, str(func_args)[:200])
                    stream_sink.on_stream_end()
                    return await handle_tool_calls(agent, msg)
                reasoning = getattr(msg, "reasoning_content", None) or ""
                if reasoning:
                    stream_sink.on_thinking_token(reasoning)
                content = getattr(msg, "content", None) or ""
                if content:
                    stream_sink.on_content_token(content)
                stream_sink.on_stream_end()
                return extract_response(msg)
            raise ValueError("LLM response is not a valid stream object")
        async for chunk in _stream:
            if getattr(chunk, "usage", None) is not None:
                from bughunter.agent.pricing import record_llm_usage

                record_llm_usage(agent, chunk)
            if chunk.choices and len(chunk.choices) > 0:
                delta = chunk.choices[0].delta

                # Handle reasoning_content (DeepSeek R1, etc.)
                reasoning = getattr(delta, "reasoning_content", None) or ""
                if reasoning:
                    reasoning_buffer += reasoning
                    stream_sink.on_thinking_token(reasoning)

                # Handle content
                content = getattr(delta, "content", None) or ""
                if content:
                    if reasoning_buffer:
                        full_text += f"<thinking>\n{reasoning_buffer}\n</thinking>\n"
                        reasoning_buffer = ""
                    stream_sink.on_content_token(content)
                    full_text += content

                # Handle tool_calls (streaming chat mode also needs processing)
                _collect_tool_call_deltas(delta, tool_calls_chunks)

        if reasoning_buffer:
            full_text += f"<thinking>\n{reasoning_buffer}\n</thinking>\n"

        stream_sink.on_stream_end()

        # If tool_calls present, execute tools and return result (mirrors call_llm logic)
        if tool_calls_chunks:
            tool_calls = _assemble_tool_calls(tool_calls_chunks)

            if tool_calls:
                dummy_msg = type("obj", (object,), {
                    "content": full_text,
                    "tool_calls": tool_calls,
                })()
                for tc in tool_calls:
                    stream_sink.on_tool_call(tc.function.name, tc.function.arguments[:200])

                return await handle_tool_calls(agent, dummy_msg)

        return full_text

    except Exception as e:
        # Fallback to non-streaming on streaming-related errors or general failures
        error_text = str(e).lower()
        streaming_markers = [
            "not supported", "not implemented", "streaming",
            "requires an object with __aiter__",
            "stream is not iterable", "doesn't support",
            "not a valid stream",
        ]
        if any(marker in error_text for marker in streaming_markers):
            # Provider doesn't support streaming or other streaming error, fall back
            pass
        else:
            # Other error, re-raise
            raise

    # Degrade to non-streaming call_llm (with retry + tool_calls handling), consistent behavior
    return await call_llm(agent, system_prompt)


async def call_llm_auto_stream(
    agent: Any,
    system_prompt: str,
    round_context: str,
    stream_sink: Optional["StreamSink"] = None,
) -> str:
    """Call the LLM in auto-pentest mode with streaming output.

    Args:
        agent: AgentCore instance
        system_prompt: System prompt
        round_context: Round context for auto mode
        stream_sink: Output sink for streaming (None = silent)

    Returns:
        Full response text
    """
    if stream_sink is None:
        stream_sink = _NullSink()

    client = agent._get_client()

    # Use scoped context instead of full history (Decepticon-inspired optimization)
    messages = build_scoped_context(agent, system_prompt, round_context)
    tools = agent._build_openai_tools()

    kwargs = build_chat_completion_kwargs(agent, messages, tools)

    try:
        # First LLM call with streaming
        stream_sink.on_status("Thinking...")
        response, _ = await _call_with_persistent_retries(
            agent,
            lambda: client.chat.completions.create(**kwargs, stream=True),
            "Auto-stream",
            base_kwargs=kwargs,
        )

        full_text = ""
        reasoning_buffer = ""
        tool_calls_chunks: list[dict] = []

        # Auto-adapt sync/async Stream
        _stream = _ensure_async_iter(response)
        if _stream is None:
            if hasattr(response, "choices") and response.choices:
                from bughunter.agent.pricing import record_llm_usage

                record_llm_usage(agent, response)
                choice = response.choices[0]
                msg = choice.message
                full_text = getattr(msg, "content", "") or ""
                if stream_sink and full_text:
                    stream_sink.on_content_token(full_text)
                    stream_sink.on_stream_end()
                if getattr(msg, "tool_calls", None):
                    tool_calls = msg.tool_calls
                    for tc in tool_calls:
                        func_args = getattr(tc.function, "arguments", "") or ""
                        func_name = getattr(tc.function, "name", "") or ""
                        stream_sink.on_tool_call(func_name, func_args[:200])
                    tool_results, skipped_info = await handle_tool_calls_with_results(agent, msg)
                    for tr in tool_results:
                        if isinstance(tr, dict) and "content" in tr:
                            content = tr["content"]
                            if len(content) > 200:
                                content = content[:200] + "..."
                            stream_sink.on_tool_result(content)
                    return _format_tool_results_fallback(tool_results, skipped_info)
                return full_text
            raise ValueError("LLM response is not a valid stream object")
        async for chunk in _stream:
            if getattr(chunk, "usage", None) is not None:
                from bughunter.agent.pricing import record_llm_usage

                record_llm_usage(agent, chunk)
            if chunk.choices and len(chunk.choices) > 0:
                delta = chunk.choices[0].delta

                # Handle reasoning_content
                reasoning = getattr(delta, "reasoning_content", None) or ""
                if reasoning:
                    reasoning_buffer += reasoning
                    stream_sink.on_thinking_token(reasoning)

                # Handle content
                content = getattr(delta, "content", None) or ""
                if content:
                    if reasoning_buffer:
                        full_text += f"<thinking>\n{reasoning_buffer}\n</thinking>\n"
                        reasoning_buffer = ""
                    stream_sink.on_content_token(content)
                    full_text += content

                # Handle tool_calls
                _collect_tool_call_deltas(delta, tool_calls_chunks)

        stream_sink.on_stream_end()

        # Flush reasoning (reset buffer to avoid leaking into second-round summary stream)
        if reasoning_buffer:
            full_text += f"<thinking>\n{reasoning_buffer}\n</thinking>\n"
            reasoning_buffer = ""

        # Check if we have tool calls
        choice_dummy = type("obj", (object,), {"message": type("obj", (object,), {
            "content": full_text,
            "tool_calls": None,
        })()})()

        # Reconstruct message for tool call handling
        # We need to check if there are tool calls from the accumulated chunks
        if tool_calls_chunks:
            tool_calls = _assemble_tool_calls(tool_calls_chunks)

            if tool_calls:
                # Streaming-assembled tool_calls only exist in delta fragments; backfill to aggregated message
                # Patch the dummy message with actual tool calls
                choice_dummy.message.tool_calls = tool_calls
                # Execute tool calls
                for tc in tool_calls:
                    stream_sink.on_tool_call(tc.function.name, tc.function.arguments[:200])

                tool_results, skipped_info = await handle_tool_calls_with_results(agent, choice_dummy.message)

                for tr in tool_results:
                    if isinstance(tr, dict) and "content" in tr:
                        content = tr["content"]
                        if len(content) > 200:
                            content = content[:200] + "..."
                        stream_sink.on_tool_result(content)

                # Continue with the messages including tool results
                assistant_msg = {
                    "role": "assistant",
                    "content": full_text,
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in tool_calls
                    ],
                }
                messages.append(assistant_msg)

                for tool_result in tool_results:
                    if isinstance(tool_result, dict) and "tool_call_id" in tool_result:
                        messages.append({
                            "role": "tool",
                            "tool_call_id": tool_result["tool_call_id"],
                            "content": tool_result.get("content", ""),
                        })

                # Multi-round streaming continuation: handle 2nd+ round tool calls
                _MAX_STREAM_CONTINUATIONS = 3
                kwargs["messages"] = _fit_context_window(agent, messages)

                for _cont_round in range(_MAX_STREAM_CONTINUATIONS):
                    stream_sink.on_status(
                        "Summarizing..." if _cont_round == 0 else f"Continuing... (round {_cont_round + 2})"
                    )

                    try:
                        response2, _ = await _call_with_persistent_retries(
                            agent,
                            lambda: client.chat.completions.create(**kwargs, stream=True),
                            f"Auto-stream-continuation-round{_cont_round}",
                            base_kwargs=kwargs,
                        )
                        full_text = ""
                        reasoning_buffer = ""
                        tool_calls_chunks2: list[dict] = []

                        _stream2 = _ensure_async_iter(response2)
                        cont_tool_calls: list[Any] = []
                        if _stream2 is None:
                            if hasattr(response2, "choices") and response2.choices:
                                msg2 = response2.choices[0].message
                                reasoning2 = getattr(msg2, "reasoning_content", None) or ""
                                if reasoning2:
                                    stream_sink.on_thinking_token(reasoning2)
                                content2 = getattr(msg2, "content", None) or ""
                                if content2:
                                    stream_sink.on_content_token(content2)
                                full_text = extract_response(msg2)
                                cont_tool_calls = list(getattr(msg2, "tool_calls", None) or [])
                                if not cont_tool_calls:
                                    stream_sink.on_stream_end()
                                    return full_text
                            else:
                                raise ValueError("LLM response is not a valid stream object")
                        else:
                            async for chunk in _stream2:
                                if chunk.choices and len(chunk.choices) > 0:
                                    delta = chunk.choices[0].delta
                                    reasoning = getattr(delta, "reasoning_content", None) or ""
                                    if reasoning:
                                        reasoning_buffer += reasoning
                                        stream_sink.on_thinking_token(reasoning)

                                    content = getattr(delta, "content", None) or ""
                                    if content:
                                        if reasoning_buffer:
                                            full_text += f"<thinking>\n{reasoning_buffer}\n</thinking>\n"
                                            reasoning_buffer = ""
                                        stream_sink.on_content_token(content)
                                        full_text += content

                                    _collect_tool_call_deltas(delta, tool_calls_chunks2)

                            if reasoning_buffer:
                                full_text += f"<thinking>\n{reasoning_buffer}\n</thinking>\n"

                            # Check if this continuation has tool calls
                            if not tool_calls_chunks2:
                                # No more tool calls — we're done
                                stream_sink.on_stream_end()
                                return full_text

                            # Assemble and execute tool calls from this continuation
                            cont_tool_calls = _assemble_tool_calls(tool_calls_chunks2)
                            if not cont_tool_calls:
                                stream_sink.on_stream_end()
                                return full_text

                        for tc in cont_tool_calls:
                            stream_sink.on_tool_call(tc.function.name, tc.function.arguments[:200])

                        cont_results, cont_skipped = await handle_tool_calls_with_results(
                            agent,
                            type("obj", (object,), {"content": full_text, "tool_calls": cont_tool_calls})(),
                        )

                        for tr in cont_results:
                            if isinstance(tr, dict) and "content" in tr:
                                c = tr["content"]
                                if len(c) > 200:
                                    c = c[:200] + "..."
                                stream_sink.on_tool_result(c)

                        # Build messages for next continuation
                        cont_executed = [tc["tool_call"] for tc in cont_results if isinstance(tc, dict) and "tool_call" in tc]
                        asst_msg = {
                            "role": "assistant",
                            "content": full_text,
                            "tool_calls": [
                                {"id": tc.id, "type": "function", "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                                for tc in cont_executed
                            ],
                        }
                        messages.append(asst_msg)
                        for tr_item in cont_results:
                            if isinstance(tr_item, dict) and "tool_call_id" in tr_item:
                                messages.append({
                                    "role": "tool",
                                    "tool_call_id": tr_item["tool_call_id"],
                                    "content": tr_item.get("content", ""),
                                })
                        kwargs["messages"] = _fit_context_window(agent, messages)

                    except Exception as e2:
                        error_text = str(e2).lower()
                        if _is_non_retriable_llm_error(error_text):
                            fallback = _format_tool_results_fallback(tool_results, skipped_info)
                            return fallback
                        return f"[tool results processed] Follow-up analysis error: {e2}"

                # Exhausted continuation rounds — final summary without tools
                stream_sink.on_status("Final summary...")
                try:
                    no_tools_kwargs = dict(kwargs)
                    no_tools_kwargs.pop("tools", None)
                    no_tools_kwargs.pop("tool_choice", None)
                    resp_final, _ = await _call_with_persistent_retries(
                        agent,
                        lambda: client.chat.completions.create(**no_tools_kwargs, stream=True),
                        "Auto-stream-final-summary",
                        base_kwargs=no_tools_kwargs,
                    )
                    full_text = ""
                    _sf = _ensure_async_iter(resp_final)
                    if _sf:
                        async for chunk in _sf:
                            if chunk.choices and len(chunk.choices) > 0:
                                c = getattr(chunk.choices[0].delta, "content", None) or ""
                                if c:
                                    stream_sink.on_content_token(c)
                                    full_text += c
                    elif hasattr(resp_final, "choices") and resp_final.choices:
                        msg_final = resp_final.choices[0].message
                        full_text = extract_response(msg_final)
                        if full_text:
                            stream_sink.on_content_token(full_text)
                    stream_sink.on_stream_end()
                    return full_text
                except Exception:
                    stream_sink.on_stream_end()
                    return full_text or "[continuation exhausted]"

        # Context already written by caller, not duplicated here
        return full_text

    except (NotImplementedError, ValueError, Exception) as e:
        error_text = str(e).lower()
        if not any(
            marker in error_text
            for marker in [
                "not supported", "not implemented", "streaming",
            ]
        ):
            raise

    # Fallback to non-streaming
    return await call_llm_auto(agent, system_prompt, round_context)


# === Stream Output Protocol ===


@runtime_checkable
class StreamSink(Protocol):
    """Abstract output stream sink.

    The LLM call layer routes output to different targets (CLI/Web/silent) via this interface.
    Placed in llm_client.py per the module placement guidelines in CONTRIBUTING.md.
    """

    def on_status(self, message: str) -> None:
        """Display a status hint (e.g. 'Thinking...')."""
        ...

    def on_thinking_token(self, token: str) -> None:
        """Receive a thinking/reasoning token (display is optional)."""
        ...

    def on_content_token(self, token: str) -> None:
        """Receive a content token."""
        ...

    def on_tool_call(self, tool_name: str, args: str) -> None:
        """Display a tool call notification."""
        ...

    def on_tool_result(self, result_summary: str) -> None:
        """Display a tool result summary."""
        ...

    def on_stream_end(self) -> None:
        """Stream-end callback (newline/cleanup)."""
        ...


class _NullSink:
    """No-op implementation, ensures no output when no sink is provided."""

    def on_status(self, message: str) -> None:
        pass

    def on_thinking_token(self, token: str) -> None:
        pass

    def on_content_token(self, token: str) -> None:
        pass

    def on_tool_call(self, tool_name: str, args: str) -> None:
        pass

    def on_tool_result(self, result_summary: str) -> None:
        pass

    def on_stream_end(self) -> None:
        pass


# ── Scoped Context Builder (Decepticon-inspired) ───────────────────


# Number of recent assistant messages to keep in rolling window
_ROLLING_WINDOW_SIZE = 2


def build_scoped_context(
    agent: Any,
    system_prompt: str,
    round_context: str,
    *,
    rolling_window: int = _ROLLING_WINDOW_SIZE,
) -> list[dict[str, Any]]:
    """Build a minimal, scoped context for a single round.

    Instead of sending the entire conversation history (which can be 30-60K
    tokens after 10+ rounds), this builds a fresh context containing only:

    1. System prompt
    2. A target state summary extracted from the Blackboard/SessionState
       (facts, findings, executed steps — NOT chat history)
    3. The last N assistant+user message pairs (rolling window)
    4. The current round context

    Inspired by Decepticon's "fresh context per objective" pattern where each
    specialist agent receives a clean context window scoped to its task.

    This reduces per-round input tokens from ~30-60K to ~4-16K, cutting
    API latency by 5-10x.
    """
    messages: list[dict[str, Any]] = []

    # 1. System prompt
    messages.append({"role": "system", "content": system_prompt})

    # 2. Target state summary from Blackboard (replaces accumulated chat history)
    state_summary = _build_target_state_summary(agent)
    if state_summary:
        messages.append({
            "role": "user",
            "content": f"[Target State Summary]\n{state_summary}",
        })

    # 3. Rolling window of recent messages (preserve assistant.tool_calls + tool groups)
    all_messages = agent.context.get_messages()
    if all_messages and rolling_window > 0:
        recent = all_messages[-(rolling_window * 3):]
        while recent and recent[0].get("role") == "tool":
            recent = recent[1:]
        for msg in recent:
            messages.append(msg)

    # 4. Current round context (only append when non-empty)
    if round_context:
        messages.append({"role": "user", "content": round_context})

    # Apply content capping and context window fitting
    messages = _fit_context_window(agent, messages)

    return messages


def _build_target_state_summary(agent: Any) -> str:
    """Extract a concise target state summary from SessionState and Blackboard.

    This replaces the pattern of relying on accumulated chat history to carry
    forward knowledge. Instead, we read structured state directly from the
    Blackboard graph, findings list, and executed steps.

    Produces a compact summary (~500-2000 chars) containing:
    - Target info
    - Current phase
    - Discovered services/ports (from Blackboard facts)
    - Vulnerability findings (from SessionState)
    - Key executed steps
    - Failed paths to avoid
    """
    state = getattr(getattr(agent, "context", None), "state", None)
    if state is None:
        return ""

    parts: list[str] = []

    # Target
    target = getattr(state, "target", "")
    if target:
        parts.append(f"Target: {target}")

    # Phase
    phase = getattr(state, "phase", None)
    if phase:
        phase_val = phase.value if hasattr(phase, "value") else str(phase)
        parts.append(f"Phase: {phase_val}")

    # Blackboard facts (key discoveries: ports, services, tech stack)
    board = getattr(state, "board", None)
    if board is not None:
        facts = getattr(board, "facts", [])
        if facts:
            fact_lines = []
            for f in facts[-10:]:
                desc = getattr(f, "description", str(f))
                if len(desc) > 160:
                    desc = desc[:160] + "..."
                fact_lines.append(f"  • {desc}")
            if fact_lines:
                parts.append("Facts:\n" + "\n".join(fact_lines))

    # Findings
    findings = getattr(state, "findings", [])
    if findings:
        finding_lines = []
        for finding in findings[-6:]:
            title = getattr(finding, "title", str(finding))
            severity = getattr(finding, "severity", "?")
            evidence = getattr(finding, "evidence", "")[:80]
            finding_lines.append(f"  • [{severity}] {title}: {evidence}")
        parts.append(f"Findings ({len(findings)}):\n" + "\n".join(finding_lines))

    # Recent executed steps (what's been done)
    steps = getattr(state, "executed_steps", [])
    if steps:
        recent_steps = steps[-5:]
        step_lines = [f"  • {s[:120]}" for s in recent_steps]
        parts.append(f"Steps ({len(steps)}):\n" + "\n".join(step_lines))

    # Notes (key observations)
    notes = getattr(state, "notes", [])
    if notes:
        recent_notes = notes[-5:]
        note_lines = [f"  • {n[:150]}" for n in recent_notes]
        parts.append("Notes:\n" + "\n".join(note_lines))

    # Recon dimension completion status
    recon_dims = getattr(state, "recon_dimensions_completed", {})
    if recon_dims:
        dim_status = ", ".join(
            f"{dim}: {'✓' if done else '○'}"
            for dim, done in recon_dims.items()
        )
        parts.append(f"Recon coverage: {dim_status}")

    return "\n".join(parts)
