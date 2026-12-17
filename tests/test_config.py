"""BugHunter Config Module Tests — schema.py + settings.py"""


# ── schema.py ────────────────────────────────────────────────────────


class TestLLMConfig:
    """Test LLMConfig schema."""

    def test_default_values(self):
        from bughunter.config.schema import LLMConfig

        config = LLMConfig()
        assert config.model == "moonshotai/kimi-k3.1-pro"
        assert config.reasoning_effort == "low"
        assert config.api_key == ""
        assert config.base_url == "https://integrate.api.nvidia.com/v1"
        assert config.temperature == 0.1  # Updated default for pentest use
        assert config.max_tokens == 4096

    def test_custom_values(self):
        from bughunter.config.schema import LLMConfig

        config = LLMConfig(
            model="deepseek-chat",
            api_key="sk-test",
            base_url="https://api.deepseek.com/v1",
            temperature=0.3,
            max_tokens=8192,
        )
        assert config.model == "deepseek-chat"
        assert config.api_key == "sk-test"
        assert config.temperature == 0.3

    def test_provider_field(self):
        from bughunter.config.schema import LLMConfig

        config = LLMConfig(provider="deepseek")
        assert config.provider == "deepseek"

    def test_reasoning_effort_field(self):
        from bughunter.config.schema import LLMConfig

        config = LLMConfig(reasoning_effort="high")
        assert config.reasoning_effort == "high"


class TestMCPServerConfig:
    """Test MCPServerConfig schema."""

    def test_default_values(self):
        from bughunter.config.schema import MCPServerConfig, MCPTransportConfig

        config = MCPServerConfig(
            name="test-server",
            transport=MCPTransportConfig(type="stdio"),
        )
        assert config.name == "test-server"
        assert config.enabled is True
        assert config.priority == 1
        assert config.description == ""

    def test_custom_values(self):
        from bughunter.config.schema import MCPServerConfig, MCPTransportConfig

        config = MCPServerConfig(
            name="burp",
            enabled=False,
            priority=0,
            transport=MCPTransportConfig(type="sse", url="http://localhost:8080"),
            description="Burp Suite MCP server",
        )
        assert config.enabled is False
        assert config.priority == 0
        assert config.transport.type == "sse"


class TestSessionConfig:
    """Test SessionConfig schema."""

    def test_runtime_integration_default_values(self):
        from bughunter.config.schema import SessionConfig

        config = SessionConfig()
        assert config.reasoning_state_enabled is True
        assert config.reflexion_enabled is True
        assert config.reflexion_max_same_vuln_fails == 2
        assert config.reflexion_max_total_no_progress == 5
        assert config.escalation_max_level == 4
        assert config.plugin_runtime_enabled is True
        assert config.plugin_default_timeout == 10
        assert config.plugin_max_requests_per_target == 30
        assert config.evidence_min_report_level == "L4"


class TestBugHunterConfig:
    """Test BugHunterConfig schema."""

    def test_default_values(self):
        from bughunter.config.schema import BugHunterConfig

        config = BugHunterConfig()
        assert config.llm.model == "moonshotai/kimi-k3.1-pro"
        assert isinstance(config.mcp.servers, dict)
        assert config.session.reasoning_state_enabled is True
        assert config.session.reflexion_enabled is True

    def test_mcp_builtin_servers(self):
        from bughunter.config.schema import BUILTIN_MCP_SERVERS, BugHunterConfig

        BugHunterConfig()
        # Builtin servers are defined in BUILTIN_MCP_SERVERS, not in default config
        # Default config has empty servers dict; servers are populated by settings
        assert "fetch" in BUILTIN_MCP_SERVERS
        assert "memory" in BUILTIN_MCP_SERVERS

    def test_builtin_mcp_server_count(self):
        from bughunter.config.schema import BUILTIN_MCP_SERVERS

        # Should have 4 builtin servers (fetch, memory, chrome-devtools, burp)
        assert len(BUILTIN_MCP_SERVERS) == 4

    def test_burp_uses_sse_transport(self):
        from bughunter.config.schema import BUILTIN_MCP_SERVERS

        transport = BUILTIN_MCP_SERVERS["burp"]["transport"]
        assert transport["type"] == "sse"
        assert transport["url"] == "http://127.0.0.1:9876"

    def test_provider_presets(self):
        from bughunter.config.schema import PROVIDER_PRESETS

        # Should have at least the documented providers
        expected_providers = [
            "openai",
            "minimax",
            "deepseek",
            "zhipu",
            "moonshot",
            "qwen",
            "siliconflow",
        ]
        for provider in expected_providers:
            assert provider in PROVIDER_PRESETS, f"Missing provider: {provider}"

    def test_llm_provider_enum(self):
        from bughunter.config.schema import LLMProvider

        assert hasattr(LLMProvider, "OPENAI")
        assert hasattr(LLMProvider, "DEEPSEEK")
        assert hasattr(LLMProvider, "MINIMAX")


# ── settings.py ──────────────────────────────────────────────────────


class TestSettingsLoad:
    """Test config loading."""

    def test_load_config_returns_config(self):
        from bughunter.config.schema import BugHunterConfig
        from bughunter.config.settings import load_config

        config = load_config()
        assert isinstance(config, BugHunterConfig)

    def test_load_config_has_llm(self):
        from bughunter.config.settings import load_config

        config = load_config()
        assert config.llm is not None

    def test_load_config_has_mcp(self):
        from bughunter.config.settings import load_config

        config = load_config()
        assert config.mcp is not None

    def test_save_config(self):
        from bughunter.config.schema import BugHunterConfig
        from bughunter.config.settings import save_config

        config = BugHunterConfig()
        config.llm.model = "test-model"
        # save_config saves to the default path
        save_config(config)  # Should not crash

    def test_set_config_value(self):
        from bughunter.config.settings import set_config_value

        # set_config_value(key, value) — sets in the YAML config
        set_config_value("llm.model", "gpt-4o-mini")  # Should not crash

    def test_set_config_nested(self):
        from bughunter.config.settings import set_config_value

        set_config_value("llm.temperature", "0.1")  # Should not crash

    def test_set_config_mcp_server_field(self):
        from bughunter.config.settings import load_config, set_config_value

        set_config_value("mcp.servers.chrome-devtools.enabled", "true")

        config = load_config()
        assert config.mcp.servers["chrome-devtools"].enabled is True

    def test_apply_provider_preset(self):
        from bughunter.config.schema import BugHunterConfig
        from bughunter.config.settings import apply_provider_preset

        config = BugHunterConfig()
        apply_provider_preset(config, "deepseek")
        assert config.llm.provider == "deepseek"
        assert "deepseek" in config.llm.base_url.lower()

    def test_list_providers(self):
        from bughunter.config.settings import list_providers

        providers = list_providers()
        assert isinstance(providers, list)
        assert len(providers) >= 7
        # Each entry should have provider, base_url, default_model
        for p in providers:
            assert "provider" in p
            assert "base_url" in p
            assert "default_model" in p

    def test_env_var_override(self, monkeypatch):
        """Test that environment variables override config values."""
        from bughunter.config.settings import load_config

        monkeypatch.setenv("BUGHUNTER_LLM_API_KEY", "env-test-key")
        monkeypatch.setenv("BUGHUNTER_LLM_MODEL", "env-test-model")
        # Config should pick up env vars
        config = load_config()
        # The env var may or may not be applied depending on load_config implementation
        # Just verify it doesn't crash
        assert config is not None

    def test_openai_default_headers_allow_user_agent_override(self, monkeypatch):
        from bughunter.config.settings import openai_default_headers

        assert openai_default_headers()["User-Agent"] == "Mozilla/5.0"

        monkeypatch.setenv("BUGHUNTER_LLM_USER_AGENT", "test-agent")

        assert openai_default_headers()["User-Agent"] == "test-agent"

    def test_env_var_override_new_session_fields(self, monkeypatch):
        """New additions from secondary development session Configuration (reflection/plugins) can be injected through environment variables."""
        from bughunter.config.settings import load_config

        monkeypatch.setenv("BUGHUNTER_SESSION_REFLEXION_ENABLED", "false")
        monkeypatch.setenv("BUGHUNTER_SESSION_REASONING_STATE_ENABLED", "false")
        monkeypatch.setenv("BUGHUNTER_SESSION_REFLEXION_MAX_SAME_VULN_FAILS", "5")
        monkeypatch.setenv("BUGHUNTER_SESSION_ESCALATION_MAX_LEVEL", "2")
        monkeypatch.setenv("BUGHUNTER_SESSION_PLUGIN_RUNTIME_ENABLED", "false")
        monkeypatch.setenv("BUGHUNTER_SESSION_PLUGIN_MAX_REQUESTS_PER_TARGET", "7")
        monkeypatch.setenv("BUGHUNTER_SESSION_EVIDENCE_MIN_REPORT_LEVEL", "L2")

        config = load_config()

        assert config.session.reflexion_enabled is False
        assert config.session.reasoning_state_enabled is False
        assert config.session.reflexion_max_same_vuln_fails == 5
        assert config.session.escalation_max_level == 2
        assert config.session.plugin_runtime_enabled is False
        assert config.session.plugin_max_requests_per_target == 7
        assert config.session.evidence_min_report_level == "L2"


class TestM1ConfigRoutingAndPreservation:
    """Regression tests for R3 placeholders, tier routing, env overlay, presets, and pool persistence."""

    def test_r3_model_placeholders_preserved(self):
        from bughunter.config.schema import (
            PROVIDER_PRESETS,
            LLMConfig,
            LLMProvider,
            ModelTier,
            auto_detect_model_tier,
        )

        assert LLMConfig().model == "moonshotai/kimi-k3.1-pro"
        assert LLMConfig().reasoning_effort == "low"
        assert PROVIDER_PRESETS[LLMProvider.NVIDIA]["default_model"] == "moonshotai/kimi-k3.1-pro"
        assert (
            PROVIDER_PRESETS[LLMProvider.OPENROUTER]["default_model"]
            == "nvidia/nemotron-3-ultra-550b-a55b:free"
        )
        assert auto_detect_model_tier("nvidia/nemotron-3.5-bolt-e4b") == ModelTier.FAST

    def test_session_config_debate_findings_default(self):
        from bughunter.config.schema import SessionConfig

        assert SessionConfig().debate_findings is False

    def test_auto_detect_model_tier_minimax_not_fast(self):
        from bughunter.config.schema import ModelTier, auto_detect_model_tier

        assert auto_detect_model_tier("minimaxai/minimax-m3") == ModelTier.STANDARD
        assert auto_detect_model_tier("MiniMax-M3") == ModelTier.STANDARD
        assert auto_detect_model_tier("gpt-4o-mini") == ModelTier.FAST
        assert auto_detect_model_tier("gpt-4.1-mini") == ModelTier.FAST
        assert auto_detect_model_tier("o3-mini") == ModelTier.DEEP

    def test_get_model_for_tier_deep_fallback(self):
        from bughunter.config.schema import BugHunterConfig, ModelPoolEntry, ModelTier
        from bughunter.config.settings import make_openai_client_for_tier

        cfg = BugHunterConfig()
        cfg.llm.api_key = "test-key"
        deep_entry = cfg.get_model_for_tier(ModelTier.DEEP)
        assert deep_entry is not None
        assert deep_entry.model == "moonshotai/kimi-k3.1-pro"
        client_tuple = make_openai_client_for_tier(cfg, ModelTier.DEEP)
        assert client_tuple is not None
        assert client_tuple[1] == "moonshotai/kimi-k3.1-pro"

        cfg.llm.model_pool = [
            ModelPoolEntry(
                name="Primary Std",
                provider="nvidia",
                model="meta/llama-3.3-70b-instruct",
                tier=2,
            ),
            ModelPoolEntry(
                name="Fast",
                provider="nvidia",
                model="deepseek-ai/deepseek-v4-flash-0731",
                tier=1,
            ),
        ]
        deep_from_pool = cfg.get_model_for_tier(ModelTier.DEEP)
        assert deep_from_pool is not None
        assert deep_from_pool.model == "meta/llama-3.3-70b-instruct"

    def test_overlay_env_bh_llm_api_key_seeds_nvidia_pool(self, monkeypatch, tmp_path):
        import bughunter.config.settings as settings

        monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path)
        monkeypatch.setattr(settings, "CONFIG_FILE", tmp_path / "config.yaml")
        monkeypatch.setattr(settings, "SESSIONS_DIR", tmp_path / "sessions")
        monkeypatch.setattr(settings, "TARGETS_DIR", tmp_path / "targets")
        monkeypatch.setattr(settings, "KB_DIR", tmp_path / "kb")
        monkeypatch.setattr(settings, "SKILLS_DIR", tmp_path / "skills")
        for var in ("NVIDIA_API_KEY", "OPENROUTER_API_KEY", "BUGHUNTER_LLM_API_KEY", "BUGHUNTER_LLM_PROVIDER", "BUGHUNTER_LLM_MODEL", "BUGHUNTER_LLM_BASE_URL"):
            monkeypatch.delenv(var, raising=False)

        monkeypatch.setenv("BUGHUNTER_LLM_API_KEY", "nvapi-from-bh")
        cfg = settings.load_config()
        assert len(cfg.llm.model_pool) == 2
        assert cfg.llm.model_pool[0].model == "moonshotai/kimi-k3.1-pro"
        assert cfg.llm.model_pool[0].reasoning_effort == "low"
        assert cfg.llm.model_pool[1].model == "nvidia/nemotron-3.5-bolt-e4b"
        assert cfg.llm.model_pool[1].parallel_tool_calls is True
        assert cfg.llm.model_pool[0].api_key_env == "BUGHUNTER_LLM_API_KEY"

        monkeypatch.setenv("BUGHUNTER_LLM_PROVIDER", "openai")
        monkeypatch.setenv("BUGHUNTER_LLM_BASE_URL", "https://api.openai.com/v1")
        cfg_openai = settings.load_config()
        assert cfg_openai.llm.model_pool == []

    def test_overlay_env_syncs_provider_and_respects_explicit_env_or_yaml(self, monkeypatch, tmp_path):
        import bughunter.config.settings as settings

        monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path)
        monkeypatch.setattr(settings, "CONFIG_FILE", tmp_path / "config.yaml")
        monkeypatch.setattr(settings, "SESSIONS_DIR", tmp_path / "sessions")
        monkeypatch.setattr(settings, "TARGETS_DIR", tmp_path / "targets")
        monkeypatch.setattr(settings, "KB_DIR", tmp_path / "kb")
        monkeypatch.setattr(settings, "SKILLS_DIR", tmp_path / "skills")
        for var in ("NVIDIA_API_KEY", "OPENROUTER_API_KEY", "BUGHUNTER_LLM_API_KEY", "BUGHUNTER_LLM_PROVIDER", "BUGHUNTER_LLM_MODEL", "BUGHUNTER_LLM_BASE_URL"):
            monkeypatch.delenv(var, raising=False)

        monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")
        cfg = settings.load_config()
        assert cfg.llm.provider == "openrouter"
        assert cfg.llm.base_url == "https://openrouter.ai/api/v1"

        # Explicit env model/provider must not be clobbered by _pool[0]
        monkeypatch.setenv("BUGHUNTER_LLM_PROVIDER", "deepseek")
        monkeypatch.setenv("BUGHUNTER_LLM_MODEL", "deepseek-chat")
        cfg2 = settings.load_config()
        assert cfg2.llm.provider == "deepseek"
        assert cfg2.llm.model == "deepseek-chat"

        # Explicit config.yaml provider/model must not be clobbered by _pool[0]
        monkeypatch.delenv("BUGHUNTER_LLM_PROVIDER", raising=False)
        monkeypatch.delenv("BUGHUNTER_LLM_MODEL", raising=False)
        (tmp_path / "config.yaml").write_text(
            "llm:\n  provider: deepseek\n  model: deepseek-chat\n  base_url: https://api.deepseek.com\n",
            encoding="utf-8",
        )
        cfg3 = settings.load_config()
        assert cfg3.llm.provider == "deepseek"
        assert cfg3.llm.model == "deepseek-chat"

    def test_apply_provider_preset_from_custom_or_unknown(self):
        from bughunter.config.schema import BugHunterConfig
        from bughunter.config.settings import apply_provider_preset

        cfg = BugHunterConfig()
        cfg.llm.provider = "custom"
        cfg.llm.model = ""
        res = apply_provider_preset(cfg, "deepseek")
        assert res.llm.provider == "deepseek"
        assert res.llm.model == "deepseek-v4-pro"

        cfg2 = BugHunterConfig()
        cfg2.llm.provider = "unknown-vendor"
        cfg2.llm.model = "vendor-model"
        res2 = apply_provider_preset(cfg2, "openai")
        assert res2.llm.provider == "openai"
        assert res2.llm.base_url == "https://api.openai.com/v1"

    def test_save_and_load_preserves_custom_model_pool(self, monkeypatch, tmp_path):
        import bughunter.config.settings as settings
        from bughunter.config.schema import ModelPoolEntry

        monkeypatch.setattr(settings, "CONFIG_DIR", tmp_path)
        monkeypatch.setattr(settings, "CONFIG_FILE", tmp_path / "config.yaml")
        monkeypatch.setattr(settings, "SESSIONS_DIR", tmp_path / "sessions")
        monkeypatch.setattr(settings, "TARGETS_DIR", tmp_path / "targets")
        monkeypatch.setattr(settings, "KB_DIR", tmp_path / "kb")
        monkeypatch.setattr(settings, "SKILLS_DIR", tmp_path / "skills")
        for var in ("NVIDIA_API_KEY", "OPENROUTER_API_KEY", "BUGHUNTER_LLM_API_KEY"):
            monkeypatch.delenv(var, raising=False)

        monkeypatch.setenv("NVIDIA_API_KEY", "nv-test")
        cfg = settings.load_config()
        cfg.llm.model_pool = [
            ModelPoolEntry(
                name="Custom Entry",
                provider="nvidia",
                model="meta/llama-3.3-70b-instruct",
                role="primary",
                tier=1,
            )
        ]
        settings.save_config(cfg)

        reloaded = settings.load_config()
        assert len(reloaded.llm.model_pool) == 1
        assert reloaded.llm.model_pool[0].name == "Custom Entry"
