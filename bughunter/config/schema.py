"""Bug Hunter configuration schema — Pydantic models for type-safe config."""

from __future__ import annotations

import os
import re
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

# ── Model Tier System (Decepticon-inspired eco/max/test profiles) ───


class ModelTier(str, Enum):
    """Tiered model classification for automatic task routing.

    Inspired by Decepticon's tiered model profiles where different task
    complexities are routed to appropriately-sized models:
    - FAST: Quick, cheap models for recon parsing, log summarization,
            nmap XML extraction, output compression
    - STANDARD: General-purpose models for vulnerability analysis,
                exploit development, report generation
    - DEEP: Heavy reasoning models for complex exploit chains,
            multi-step attacks, advanced analysis
    """

    FAST = "fast"
    STANDARD = "standard"
    DEEP = "deep"


# Patterns used to auto-classify models into tiers based on model name/ID
_FAST_MODEL_PATTERNS = [
    "flash", "mini", "lite", "turbo", "instant", "haiku",
    "bolt", "e4b", "nemotron-3.5-bolt",
    "deepseek-v3", "deepseek-v4-flash", "yi-lightning",
    "step-3.5-flash", "sensenova-6.7-flash",
    "gpt-4.1-mini", "gpt-4o-mini",
    "gemini-2.5-flash", "gemini-2.0-flash",
]
_DEEP_MODEL_PATTERNS = [
    "thinking", "o1", "o3", "o4", "gpt-5",
    "claude-opus", "claude-4-opus",
    "r1", "deepthink",
    "qwq",
]

# ── LLM Provider Presets ────────────────────────────────────────────


class LLMProvider(str, Enum):
    """Supported LLM providers with OpenAI-compatible APIs."""

    OPENAI = "openai"
    NVIDIA = "nvidia"
    OPENROUTER = "openrouter"
    MINIMAX = "minimax"
    DEEPSEEK = "deepseek"
    ZHIPU = "zhipu"
    MOONSHOT = "moonshot"
    QWEN = "qwen"
    SILICONFLOW = "siliconflow"
    DOUBAO = "doubao"
    BAICHUAN = "baichuan"
    STEPFUN = "stepfun"
    SENSETIME = "sensetime"
    YI = "yi"
    CUSTOM = "custom"


# Provider preset definitions: base_url + default_model + notes
PROVIDER_PRESETS: dict[LLMProvider, dict[str, str]] = {
    LLMProvider.OPENAI: {
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o",
        "label": "OpenAI",
    },
    LLMProvider.NVIDIA: {
        "base_url": "https://integrate.api.nvidia.com/v1",
        "default_model": "moonshotai/kimi-k3.1-pro",
        "label": "NVIDIA (NIM)",
    },
    LLMProvider.OPENROUTER: {
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "nvidia/nemotron-3-ultra-550b-a55b:free",
        "label": "OpenRouter",
    },
    LLMProvider.MINIMAX: {
        "base_url": "https://api.minimaxi.com/v1",
        "default_model": "MiniMax-M3",
        "label": "MiniMax",
    },
    LLMProvider.DEEPSEEK: {
        "base_url": "https://api.deepseek.com",
        "default_model": "deepseek-v4-pro",
        "label": "DeepSeek",
    },
    LLMProvider.ZHIPU: {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "default_model": "glm-5.2",
        "label": "Zhipu GLM",
    },
    LLMProvider.MOONSHOT: {
        "base_url": "https://api.moonshot.cn/v1",
        "default_model": "kimi-k2.6",
        "label": "Kimi (Moonshot)",
    },
    LLMProvider.QWEN: {
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "default_model": "qwen3-max",
        "label": "Qwen (Alibaba)",
    },
    LLMProvider.SILICONFLOW: {
        "base_url": "https://api.siliconflow.cn/v1",
        "default_model": "deepseek-ai/DeepSeek-V4-Flash",
        "label": "SiliconFlow",
    },
    LLMProvider.DOUBAO: {
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "default_model": "Doubao-Seed-2.0-Pro",
        "label": "Doubao (ByteDance)",
    },
    LLMProvider.BAICHUAN: {
        "base_url": "https://api.baichuan-ai.com/v1",
        "default_model": "Baichuan4-Turbo",
        "label": "Baichuan",
    },
    LLMProvider.STEPFUN: {
        "base_url": "https://api.stepfun.com/v1",
        "default_model": "step-3.5-flash",
        "label": "StepFun",
    },
    LLMProvider.SENSETIME: {
        "base_url": "https://api.sensenova.cn/v1",
        "default_model": "SenseNova-6.7-Flash-Lite",
        "label": "SenseTime (SenseNova)",
    },
    LLMProvider.YI: {
        "base_url": "https://api.lingyiwanwu.com/v1",
        "default_model": "yi-lightning",
        "label": "01.AI (Yi)",
    },
    LLMProvider.CUSTOM: {
        "base_url": "",
        "default_model": "",
        "label": "Custom",
    },
}


class FallbackProviderConfig(BaseModel):
    """Configuration for a fallback LLM provider."""

    name: str = Field(description="Provider identifier (e.g. 'openrouter', 'nvidia')")
    api_key: str = Field(description="API key for this fallback provider")
    api_keys: list[str] = Field(
        default_factory=list,
        description="Additional API keys for round-robin rotation",
    )
    base_url: str = Field(description="OpenAI-compatible API base URL")
    model: str = Field(
        default="",
        description="Model to use (empty = same as primary)",
    )
    priority: int = Field(
        default=1,
        description="Priority order: lower value = tried first",
    )


class ModelPoolEntry(BaseModel):
    """A single model in the cooperative pool."""
    name: str = Field(description="Human-readable name for this model")
    provider: str = Field(description="Provider: nvidia, openrouter, etc.")
    model: str = Field(description="Full model ID (e.g. deepseek-ai/deepseek-v4-pro)")
    role: str = Field(default="fallback", description="Role: primary, secondary, fast, fallback")
    tier: int = Field(default=99, description="Priority tier (1=highest, tried first)")
    enabled: bool = Field(default=True, description="Whether this model is active in the pool")
    api_key_env: str = Field(default="", description="Env var name that holds the API key")
    base_url: str = Field(default="", description="API base URL for this model")
    task_tier: str = Field(
        default="auto",
        description="Task tier for routing: fast, standard, deep, or auto (auto-detected from model name)",
    )
    reasoning_effort: str = Field(
        default="",
        description="Optional reasoning effort override for this model (e.g. 'low', 'medium', 'high')",
    )
    parallel_tool_calls: bool | None = Field(
        default=None,
        description="Optional parallel_tool_calls flag sent when tools are enabled",
    )
    extra_body: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional provider-specific extra_body kwargs (e.g. chat_template_kwargs)",
    )

    def get_task_tier(self) -> "ModelTier":
        """Return the effective task tier, auto-detecting from model name if needed."""
        if self.task_tier and self.task_tier != "auto":
            try:
                return ModelTier(self.task_tier)
            except ValueError:
                pass
        return auto_detect_model_tier(self.model)


class TEEConfig(BaseModel):
    """Trusted Execution Environment (TEE) & Privacy Protection configuration."""

    enabled: bool = Field(
        default=False,
        description="Whether TEE & Privacy protection is active for API calls",
    )
    mode: str = Field(
        default="zero_training",
        description="TEE privacy mode: zero_training, confidential_proxy, or attestation_enclave",
    )
    proxy_url: str = Field(
        default="",
        description="API base URL of confidential TEE enclave proxy / relay",
    )
    attestation_token: str = Field(
        default="",
        description="Hardware attestation token/header for TEE enclave verification",
    )
    zero_data_retention: bool = Field(
        default=True,
        description="Enforce zero-data-retention (ZDR) anti-training headers on all LLM requests",
    )
    anonymize_sensitive_data: bool = Field(
        default=False,
        description="Sanitize credentials, tokens, and private infrastructure IPs before sending to API",
    )


class LLMConfig(BaseModel):
    """LLM provider configuration."""

    provider: str = Field(
        default="nvidia",
        description="LLM provider name (nvidia/openrouter/openai/minimax/deepseek/zhipu/moonshot/qwen/siliconflow/doubao/baichuan/stepfun/sensetime/yi/custom)",
    )
    api_key: str = Field(default="", description="API key for the chosen provider")
    base_url: str = Field(
        default="https://integrate.api.nvidia.com/v1",
        description="OpenAI-compatible API base URL (auto-filled by provider)",
    )
    model: str = Field(default="moonshotai/kimi-k3.1-pro", description="Model name to use (auto-filled by provider)")
    max_tokens: int = Field(default=4096, description="Max tokens per response")
    max_context_tokens: int = Field(
        default=128000, description="Max context window tokens before sliding-window truncation"
    )
    temperature: float = Field(default=0.1, description="Sampling temperature")
    reasoning_effort: str = Field(
        default="low", description="Reasoning effort level (OpenAI o-series / Kimi K3.1+)"
    )
    fallback_providers: list[FallbackProviderConfig] = Field(
        default_factory=list,
        description="Ordered list of fallback providers for automatic failover",
    )
    model_pool: list[ModelPoolEntry] = Field(
        default_factory=list,
        description="Cooperative model pool — multiple models with roles and tiers",
    )
    tee: TEEConfig = Field(
        default_factory=TEEConfig,
        description="Trusted Execution Environment & Privacy configuration",
    )
    _env_auto_pool_snapshot: list[dict[str, Any]] | None = PrivateAttr(default=None)


class MCPTransportConfig(BaseModel):
    """MCP server transport configuration."""

    type: str = Field(description="Transport type: stdio, sse, streamable-http")
    command: str | None = Field(default=None, description="Command to start the server (stdio)")
    args: list[str] | None = Field(default=None, description="Command arguments")
    url: str | None = Field(default=None, description="Server URL (sse / streamable-http)")
    env: dict[str, str] | None = Field(
        default=None, description="Environment variables (stdio) / HTTP headers (streamable-http)"
    )
    startup_timeout: int = Field(default=30000, description="Startup timeout in ms")
    tool_timeout: int = Field(default=300000, description="Tool call timeout in ms")


class MCPServerConfig(BaseModel):
    """Single MCP server configuration."""

    name: str = Field(description="Server identifier")
    enabled: bool = Field(default=True, description="Whether to auto-start this server")
    priority: int = Field(default=1, description="Priority: 0=critical, 1=normal, 2=optional")
    transport: MCPTransportConfig = Field(description="Transport configuration")
    description: str = Field(default="", description="Human-readable description")


class MCPServersConfig(BaseModel):
    """All MCP servers configuration."""

    servers: dict[str, MCPServerConfig] = Field(default_factory=dict)


class ReconConfig(BaseModel):
    """Information-gathering configuration: space-mapping API keys + recon knobs.

    Keys are read here OR from environment variables (FOFA_KEY, HUNTER_KEY,
    QUAKE_KEY, ZOOMEYE_KEY, SHODAN_KEY, ZEROZONE_KEY) — never hard-coded. Put real
    keys in ~/.bughunter/config.yaml (gitignored), not in source.
    """

    fofa_email: str = Field(default="", description="FOFA account email")
    fofa_key: str = Field(default="", description="FOFA API key")
    hunter_key: str = Field(default="", description="Hunter (Qi'an Xin Eagle Picture) API key")
    quake_key: str = Field(default="", description="Quake (360) API token")
    zoomeye_key: str = Field(default="", description="ZoomEye (Zhong Kui's Eye) API key")
    shodan_key: str = Field(default="", description="Shodan API key")
    zerozone_key: str = Field(default="", description="Zero Zero Security 0.zone API key")
    http_timeout: float = Field(default=15.0, description="Per-request HTTP timeout (s)")
    max_concurrency: int = Field(default=20, description="Max concurrent recon requests")
    space_size: int = Field(default=100, description="Default result size per space-mapping query")
    dir_wordlist_path: str = Field(
        default="", description="Optional path to a custom directory-bruteforce wordlist"
    )
    dir_max_requests: int = Field(
        default=1500, description="Hard cap on requests per directory-enumeration call"
    )
    js_max_files: int = Field(
        default=30, description="Max JavaScript files fetched per js_recon call"
    )


class SafetyConfig(BaseModel):
    """Safety / sandbox configuration."""

    enable_python_execute: bool = Field(
        default=True,
        description="Enable the python_execute built-in tool (disable for safer runs)",
    )
    python_execute_restricted: bool = Field(
        default=False,
        description="Restricted mode: block file I/O and network in python_execute",
    )
    python_execute_mode: str = Field(
        default="trusted-local",
        description="Execution mode for python_execute: safe, lab, trusted-local",
    )
    python_execute_max_lines: int = Field(
        default=900,
        description="Max lines of code allowed per python_execute call",
    )
    python_execute_show_warning: bool = Field(
        default=True,
        description="Show a security warning before each python_execute invocation",
    )
    python_execute_max_output_chars: int = Field(
        default=8000,
        description="Max stdout/stderr characters returned from a python_execute call",
    )
    python_execute_audit_enabled: bool = Field(
        default=True,
        description="Write python_execute audit records to the local config directory",
    )
    tool_parallel: bool = Field(
        default=True,
        description="Execute independent tool calls in a single LLM turn concurrently",
    )
    tool_max_concurrent: int = Field(
        default=5,
        description="Max number of tool calls executed concurrently per round (1=serial)",
    )
    sandbox_auto_start: bool = Field(
        default=True,
        description="Automatically start Kali Linux sandbox when REPL/TUI launches (requires Docker)",
    )
    noise_profile: str = Field(
        default="balanced",
        description="Per-host rate-limiting profile: off, quiet, balanced, aggressive",
    )


class SessionConfig(BaseModel):
    """Session / output configuration."""

    output_dir: Path = Field(default=Path("./bughunter-output"), description="Output directory")
    auto_save: bool = Field(default=True, description="Auto-save session state")
    report_format: str = Field(
        default="markdown", description="Default report format: markdown, html"
    )
    poc_language: str = Field(default="python", description="Default PoC language: python, bash")
    max_rounds: int = Field(default=15, description="Max autonomous pentest rounds (1-100)")
    # Autonomous engine: "solve" = goal-driven OODA (default), "rounds" = legacy fixed-round loop
    engine: str = Field(
        default="solve", description="Autonomous engine: solve (goal-driven) or rounds (legacy)"
    )
    # Solve-engine knobs
    solve_max_steps: int = Field(
        default=40, description="Safety cap on solve explore steps (not a fixed workflow length)"
    )
    solve_max_intents: int = Field(default=3, description="Max new intents per reason step")
    solve_max_tool_rounds: int = Field(
        default=6, description="Max tool-calling rounds per intent exploration"
    )
    solve_max_parallel: int = Field(
        default=3, description="Max intents explored concurrently per solve batch (1=serial)"
    )
    show_thinking: bool = Field(
        default=True, description="Show LLM thinking/reasoning output (default: on)"
    )
    # Dead-loop detection
    stale_rounds_threshold: int = Field(
        default=5,
        description="Consecutive rounds without progress before dead-loop warning (1-50)",
    )
    # Persistent pentest configuration
    persistent_rounds_per_cycle: int = Field(
        default=100, description="Rounds per persistent pentest cycle"
    )
    persistent_max_cycles: int = Field(
        default=10, description="Max cycles for persistent pentest (0=unlimited)"
    )
    persistent_auto_report: bool = Field(
        default=True, description="Auto-generate report after each cycle"
    )
    # Language configuration
    language: str = Field(
        default="auto", description="UI language: auto, zh, en"
    )
    reasoning_state_enabled: bool = Field(
        default=True, description="Enable reasoning state tracking"
    )
    reflexion_enabled: bool = Field(
        default=True, description="Enable reflexion feedback loop"
    )
    reflexion_max_same_vuln_fails: int = Field(
        default=2, description="Max repeated failures for the same vulnerability"
    )
    reflexion_max_total_no_progress: int = Field(
        default=5, description="Max total rounds without progress before reflexion"
    )
    escalation_max_level: int = Field(
        default=4, description="Max escalation level"
    )
    plugin_runtime_enabled: bool = Field(
        default=True, description="Enable plugin runtime"
    )
    plugin_default_timeout: int = Field(
        default=10, description="Default plugin timeout in seconds"
    )
    plugin_max_requests_per_target: int = Field(
        default=30, description="Max plugin requests per target"
    )
    evidence_min_report_level: str = Field(
        default="L4", description="Minimum evidence level for report inclusion"
    )
    # Time-budgeted scan settings
    scan_time_budget: int = Field(
        default=0,
        description="Total scan time budget in minutes (0=unlimited, recommended: 10-60)",
    )
    scan_tool_timeout_quick: int = Field(
        default=30, description="Max seconds per tool in quick recon phase"
    )
    scan_tool_timeout_standard: int = Field(
        default=120, description="Max seconds per tool in standard scan phase"
    )
    scan_tool_timeout_deep: int = Field(
        default=180, description="Max seconds per tool in deep exploitation phase"
    )
    # Sub-agent orchestration settings
    max_subagents: int = Field(
        default=3,
        description="Max concurrent sub-agents (1-10). Main agent can request more if needed.",
    )
    subagent_max_steps: int = Field(
        default=25,
        description="Max solve steps per sub-agent task (safety cap)",
    )
    subagent_max_tool_rounds: int = Field(
        default=10,
        description="Max tool-calling rounds per sub-agent intent",
    )
    enable_parallel_recon: bool = Field(
        default=False,
        description="Automatically dispatch parallel specialist sub-agents during recon phase",
    )
    enable_parallel_exploit: bool = Field(
        default=False,
        description="Automatically dispatch parallel specialist sub-agents during exploitation phase",
    )
    debate_findings: bool = Field(
        default=False,
        description="Enable Attacker/Skeptic/Judge debate validation",
    )


_MINI_BOUNDARY_RE = re.compile(r"(?:^|[-_/:])mini(?:$|[-_/:])")


def auto_detect_model_tier(model_id: str) -> ModelTier:
    """Auto-detect the appropriate tier for a model based on its name/ID.

    Uses pattern matching on the model identifier to classify it.
    DEEP patterns are checked first because models like 'o3-mini' should
    be classified as DEEP (reasoning model), not FAST.
    """
    model_lower = model_id.lower()
    # Check DEEP first — reasoning models take priority over size suffixes
    for pattern in _DEEP_MODEL_PATTERNS:
        if pattern in model_lower:
            return ModelTier.DEEP
    for pattern in _FAST_MODEL_PATTERNS:
        if pattern == "mini":
            if _MINI_BOUNDARY_RE.search(model_lower):
                return ModelTier.FAST
        elif pattern in model_lower:
            return ModelTier.FAST
    return ModelTier.STANDARD


class BugHunterConfig(BaseModel):
    """Top-level Bug Hunter configuration."""

    llm: LLMConfig = Field(default_factory=LLMConfig)
    mcp: MCPServersConfig = Field(default_factory=MCPServersConfig)
    session: SessionConfig = Field(default_factory=SessionConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    recon: ReconConfig = Field(default_factory=ReconConfig)

    model_config = ConfigDict(
        env_prefix="BUGHUNTER_",
        env_nested_delimiter="__",
    )

    def get_model_for_tier(self, tier: ModelTier) -> ModelPoolEntry | None:
        """Find the best available model for the requested tier.

        Auto-detection logic (user chose option A):
        1. Check model_pool entries for matching task_tier
        2. If no explicit match, auto-detect tier from model names
        3. Fall back to primary model if no pool configured

        Returns None if no model is available for this tier.
        """
        pool = self.llm.model_pool
        if not pool:
            if not self.llm.model:
                return None
            # No pool — check if primary model matches the requested tier
            primary_tier = auto_detect_model_tier(self.llm.model)
            if (
                primary_tier == tier
                or tier == ModelTier.STANDARD
                or (tier == ModelTier.DEEP and primary_tier == ModelTier.STANDARD)
            ):
                return ModelPoolEntry(
                    name=f"Primary ({self.llm.provider})",
                    provider=self.llm.provider,
                    model=self.llm.model,
                    role="primary",
                    tier=1,
                    enabled=True,
                    api_key_env="",
                    base_url=self.llm.base_url,
                    task_tier=primary_tier.value
                    if tier == ModelTier.DEEP and primary_tier != ModelTier.DEEP
                    else tier.value,
                )
            return None

        # Search pool for matching tier
        candidates = []
        for entry in pool:
            if not entry.enabled:
                continue
            # Check if API key is available
            if entry.api_key_env:
                if not os.environ.get(entry.api_key_env, ""):
                    continue
            detected = entry.get_task_tier()
            if detected == tier:
                candidates.append(entry)

        if candidates:
            # Return lowest-tier (highest priority) candidate
            candidates.sort(key=lambda e: e.tier)
            return candidates[0]

        # Fallback: if requesting DEEP and no deep model exists, pick highest-priority STANDARD model or primary
        if tier == ModelTier.DEEP:
            standard_candidates = [
                entry
                for entry in pool
                if entry.enabled
                and (not entry.api_key_env or os.environ.get(entry.api_key_env, ""))
                and entry.get_task_tier() == ModelTier.STANDARD
            ]
            if standard_candidates:
                standard_candidates.sort(key=lambda e: e.tier)
                return standard_candidates[0]
            if self.llm.model:
                return ModelPoolEntry(
                    name=f"Primary ({self.llm.provider})",
                    provider=self.llm.provider,
                    model=self.llm.model,
                    role="primary",
                    tier=1,
                    enabled=True,
                    api_key_env="",
                    base_url=self.llm.base_url,
                    task_tier=ModelTier.STANDARD.value,
                )

        # Fallback: if requesting FAST but no fast model exists, use primary
        if tier == ModelTier.FAST:
            return ModelPoolEntry(
                name=f"Primary ({self.llm.provider})",
                provider=self.llm.provider,
                model=self.llm.model,
                role="primary",
                tier=1,
                enabled=True,
                api_key_env="",
                base_url=self.llm.base_url,
                task_tier=ModelTier.STANDARD.value,
            )

        return None


# ── Built-in MCP server definitions (MVP) ──────────────────────────

BUILTIN_MCP_SERVERS: dict[str, dict[str, Any]] = {
    "fetch": {
        "name": "fetch",
        "enabled": True,
        "priority": 0,
        "description": "HTTP request tool for API testing & web interaction",
        "transport": {
            "type": "stdio",
            "command": "uvx",
            "args": ["mcp-server-fetch"],
        },
    },
    "memory": {
        "name": "memory",
        "enabled": True,
        "priority": 0,
        "description": "Context memory & session state persistence",
        "transport": {
            "type": "stdio",
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-memory"],
        },
    },
    "chrome-devtools": {
        "name": "chrome-devtools",
        "enabled": False,
        "priority": 0,
        "description": "Browser automation for Web app pentest",
        "transport": {
            "type": "stdio",
            "command": "npx",
            "args": ["-y", "chrome-devtools-mcp@latest"],
        },
    },
    "burp": {
        "name": "burp",
        "enabled": False,
        "priority": 0,
        "description": "Burp Suite proxy integration for HTTP interception via SSE",
        "transport": {
            "type": "sse",
            "url": "http://127.0.0.1:9876",
        },
    },
}
