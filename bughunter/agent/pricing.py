"""LLM token usage accounting and cost estimation.

Adapted and expanded from REDCELL's pricing engine to cover NVIDIA NIM,
OpenRouter, OpenAI, Anthropic, Google Gemini, DeepSeek, Kimi, GLM, Qwen,
and free/local providers.
"""

from __future__ import annotations

from typing import Any

# Prices in USD per 1M tokens: (input_per_1m, output_per_1m)
PRICES: dict[str, tuple[float, float]] = {
    "gpt-5": (5.0, 15.0),
    "gpt-4.1": (2.0, 8.0),
    "gpt-4.1-mini": (0.4, 1.6),
    "gpt-4o": (2.5, 10.0),
    "gpt-4o-mini": (0.15, 0.6),
    "o3": (2.0, 8.0),
    "o4-mini": (1.1, 4.4),
    "claude-opus": (15.0, 75.0),
    "claude-sonnet": (3.0, 15.0),
    "claude-haiku": (0.8, 4.0),
    "gemini-2.5-pro": (1.25, 10.0),
    "gemini-2.5-flash": (0.15, 0.6),
    "gemini-2.0-flash": (0.1, 0.4),
    "deepseek-v4-pro": (0.6, 1.7),
    "deepseek-v4-flash": (0.3, 0.9),
    "deepseek-v3": (0.27, 1.1),
    "deepseek-r1": (0.55, 2.19),
    "kimi-k3.1-pro": (0.6, 2.5),
    "kimi-k2.6": (0.5, 2.0),
    "nemotron-3.5-bolt": (0.15, 0.45),
    "nemotron-3-ultra": (0.6, 1.8),
    "glm-5.2": (0.5, 1.8),
    "qwen3-max": (0.6, 1.8),
    "llama-4": (0.4, 0.8),
}

_FREE_PROVIDERS = {"ollama", "local", "lmstudio"}


def _normalize_model(model: str) -> str:
    return (model or "").split("/")[-1].strip().lower()


def price_for(model: str) -> tuple[float, float] | None:
    """Resolve (input_price, output_price) per 1M tokens for a model identifier."""
    norm = _normalize_model(model)
    if not norm or norm.endswith(":free"):
        return (0.0, 0.0) if norm.endswith(":free") else None

    if norm in PRICES:
        return PRICES[norm]

    for key in sorted(PRICES.keys(), key=len, reverse=True):
        if norm.startswith(key) or key in norm:
            return PRICES[key]

    fam = norm.split("-")[0]
    for key, val in PRICES.items():
        if key.split("-")[0] == fam:
            return val
    return None


def estimate_cost(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    provider: str | None = None,
) -> float:
    """Estimate USD cost for a single LLM invocation."""
    if (provider or "").strip().lower() in _FREE_PROVIDERS:
        return 0.0
    if (model or "").strip().lower().endswith(":free"):
        return 0.0
    p = price_for(model)
    if p is None:
        return 0.0
    inp, outp = p
    cost = (max(0, int(prompt_tokens)) / 1_000_000) * inp + (
        max(0, int(completion_tokens)) / 1_000_000
    ) * outp
    return round(cost, 6)


def record_llm_usage(
    agent: Any,
    response: Any,
    *,
    model: str | None = None,
    provider: str | None = None,
) -> dict[str, Any]:
    """Extract token usage from an OpenAI response and accumulate on RuntimeState & SessionState."""
    usage = getattr(response, "usage", None)
    if usage is None:
        return {}

    prompt_toks = int(getattr(usage, "prompt_tokens", 0) or 0)
    comp_toks = int(getattr(usage, "completion_tokens", 0) or 0)
    total_toks = int(getattr(usage, "total_tokens", 0) or (prompt_toks + comp_toks))
    if prompt_toks == 0 and comp_toks == 0 and total_toks == 0:
        return {}

    llm_cfg = getattr(getattr(agent, "config", None), "llm", None)
    used_model = model or getattr(response, "model", None) or (getattr(llm_cfg, "model", "") if llm_cfg else "")
    used_provider = provider or (getattr(llm_cfg, "provider", "") if llm_cfg else "")
    cost = estimate_cost(str(used_model), prompt_toks, comp_toks, provider=str(used_provider))

    runtime = getattr(agent, "runtime", None)
    if runtime is not None:
        runtime.prompt_tokens = int(getattr(runtime, "prompt_tokens", 0) or 0) + prompt_toks
        runtime.completion_tokens = int(getattr(runtime, "completion_tokens", 0) or 0) + comp_toks
        runtime.total_tokens = int(getattr(runtime, "total_tokens", 0) or 0) + total_toks
        runtime.estimated_cost_usd = round(
            float(getattr(runtime, "estimated_cost_usd", 0.0) or 0.0) + cost, 6
        )

    session = getattr(agent, "session_state", None)
    if session is not None and hasattr(session, "token_usage") and isinstance(session.token_usage, dict):
        tu = session.token_usage
        tu["prompt_tokens"] = int(tu.get("prompt_tokens", 0) or 0) + prompt_toks
        tu["completion_tokens"] = int(tu.get("completion_tokens", 0) or 0) + comp_toks
        tu["total_tokens"] = int(tu.get("total_tokens", 0) or 0) + total_toks
        tu["estimated_cost_usd"] = round(float(tu.get("estimated_cost_usd", 0.0) or 0.0) + cost, 6)

    return {
        "prompt_tokens": prompt_toks,
        "completion_tokens": comp_toks,
        "total_tokens": total_toks,
        "estimated_cost_usd": cost,
    }
