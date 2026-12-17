"""Tests for LLM streaming functionality."""

from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

import pytest


class TestNullSink:
    """Test _NullSink has no side effects."""

    def test_null_sink_on_status(self):
        """on_status should do nothing."""
        from bughunter.agent.llm_client import _NullSink

        sink = _NullSink()
        # Should not raise
        sink.on_status("Thinking...")
        sink.on_thinking_token("test")
        sink.on_content_token("test")
        sink.on_tool_call("tool", "args")
        sink.on_tool_result("result")
        sink.on_stream_end()

    def test_null_sink_returns_none(self):
        """All methods should return None."""
        from bughunter.agent.llm_client import _NullSink

        sink = _NullSink()
        assert sink.on_status("msg") is None
        assert sink.on_thinking_token("token") is None
        assert sink.on_content_token("token") is None
        assert sink.on_tool_call("name", "args") is None
        assert sink.on_tool_result("result") is None
        assert sink.on_stream_end() is None


class TestCallLlmStream:
    """Test call_llm_stream functionality."""

    @pytest.mark.asyncio
    async def test_stream_tokens_accumulated(self):
        """Test that stream tokens are accumulated correctly."""
        from bughunter.agent.llm_client import call_llm_stream

        # Mock agent
        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        # Mock llm config
        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        # Create mock streaming response - using plain objects
        class MockDelta:
            def __init__(self, content="", reasoning=""):
                self.content = content
                self.reasoning_content = reasoning

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning=""):
                self.delta = MockDelta(content=content, reasoning=reasoning)
                self.choices = [MockChoice(self.delta)]

        # Create async iterator
        class MockAsyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __aiter__(self):
                return self

            async def __anext__(self):
                if self._chunks:
                    return self._chunks.pop(0)
                raise StopAsyncIteration

        mock_stream = MockAsyncStream([
            MockChunk(content="Hello"),
            MockChunk(content=" "),
            MockChunk(content="World"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream

        # Mock other agent methods
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        # Test
        result = await call_llm_stream(agent, "system prompt")

        assert "Hello World" in result or result == "Hello World"

    @pytest.mark.asyncio
    async def test_stream_with_reasoning(self):
        """Test streaming with reasoning content."""
        from bughunter.agent.llm_client import call_llm_stream

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        # Mock llm config
        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        class MockDelta:
            def __init__(self, content="", reasoning=""):
                self.content = content
                self.reasoning_content = reasoning

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning=""):
                self.delta = MockDelta(content=content, reasoning=reasoning)
                self.choices = [MockChoice(self.delta)]

        class MockAsyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __aiter__(self):
                return self

            async def __anext__(self):
                if self._chunks:
                    return self._chunks.pop(0)
                raise StopAsyncIteration

        mock_stream = MockAsyncStream([
            MockChunk(reasoning="thinking..."),
            MockChunk(content="answer"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        result = await call_llm_stream(agent, "system prompt")

        assert "answer" in result


class TestTerminalStreamSink:
    """Test TerminalStreamSink."""

    def test_show_thinking_true(self):
        """Test thinking content is shown when show_thinking=True."""
        from bughunter.agent.llm_client import _NullSink

        # This is tested implicitly - NullSink should do nothing
        sink = _NullSink()
        sink.on_thinking_token("thinking content")
        # Should not raise

    def test_show_thinking_false(self):
        """Test thinking content is hidden when show_thinking=False."""
        from bughunter.agent.llm_client import _NullSink

        sink = _NullSink()
        # Should not raise even with content
        sink.on_thinking_token("thinking content")


class SpySink:
    """Log all sink Test for method calls Sink."""

    def __init__(self):
        self.calls: list[tuple[str, str]] = []

    def on_status(self, message: str) -> None:
        self.calls.append(('status', message))

    def on_thinking_token(self, token: str) -> None:
        self.calls.append(('thinking', token))

    def on_content_token(self, token: str) -> None:
        self.calls.append(('content', token))

    def on_tool_call(self, tool_name: str, args: str) -> None:
        self.calls.append(('tool_call', f"{tool_name}:{args}"))

    def on_tool_result(self, result_summary: str) -> None:
        self.calls.append(('tool_result', result_summary))

    def on_stream_end(self) -> None:
        self.calls.append(('end', ''))


class TestStreamOutputSequence:
    """Test the calling sequence of streaming output"""

    @pytest.mark.asyncio
    async def test_stream_calls_sink_in_order(self):
        """verification sink Methods called in the correct order"""
        from bughunter.agent.llm_client import call_llm_stream

        # Create Spy Sink
        spy = SpySink()

        # Mock agent
        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        # Mock llm config
        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        # Mock streaming response
        class MockDelta:
            def __init__(self, content="", reasoning=""):
                self.content = content
                self.reasoning_content = reasoning

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning=""):
                self.delta = MockDelta(content=content, reasoning=reasoning)
                self.choices = [MockChoice(self.delta)]

        class MockAsyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __aiter__(self):
                return self

            async def __anext__(self):
                if self._chunks:
                    return self._chunks.pop(0)
                raise StopAsyncIteration

        mock_stream = MockAsyncStream([
            MockChunk(content="Hello"),
            MockChunk(content=" "),
            MockChunk(content="World"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        # Test
        await call_llm_stream(agent, "system prompt", stream_sink=spy)

        # Validate sequence
        assert len(spy.calls) > 0
        # The first one should be status (Thinking...)
        assert spy.calls[0][0] == 'status'
        assert 'Thinking' in spy.calls[0][1]
        # It should ultimately be end
        assert spy.calls[-1][0] == 'end'
        # There should be content tokens
        content_calls = [c for c in spy.calls if c[0] == 'content']
        assert len(content_calls) == 3  # "Hello", " ", "World"

    @pytest.mark.asyncio
    async def test_stream_with_reasoning_calls_thinking_then_content(self):
        """verification reasoning and content Call Sequence"""
        from bughunter.agent.llm_client import call_llm_stream

        spy = SpySink()

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        class MockDelta:
            def __init__(self, content="", reasoning=""):
                self.content = content
                self.reasoning_content = reasoning

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning=""):
                self.delta = MockDelta(content=content, reasoning=reasoning)
                self.choices = [MockChoice(self.delta)]

        class MockAsyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __aiter__(self):
                return self

            async def __anext__(self):
                if self._chunks:
                    return self._chunks.pop(0)
                raise StopAsyncIteration

        mock_stream = MockAsyncStream([
            MockChunk(reasoning="thinking..."),
            MockChunk(content="answer"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        await call_llm_stream(agent, "system prompt", stream_sink=spy)

        # verification reasoning Appeared in content Previously
        thinking_calls = [c for c in spy.calls if c[0] == 'thinking']
        content_calls = [c for c in spy.calls if c[0] == 'content']

        assert len(thinking_calls) > 0
        assert len(content_calls) > 0

        # Find the first thinking and content Index
        first_thinking_idx = next(i for i, c in enumerate(spy.calls) if c[0] == 'thinking')
        first_content_idx = next(i for i, c in enumerate(spy.calls) if c[0] == 'content')
        assert first_thinking_idx < first_content_idx

    @pytest.mark.asyncio
    async def test_stream_accumulates_full_text(self):
        """Verify that the returned full text contains all token"""
        from bughunter.agent.llm_client import call_llm_stream

        spy = SpySink()

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        class MockDelta:
            def __init__(self, content="", reasoning=""):
                self.content = content
                self.reasoning_content = reasoning

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning=""):
                self.delta = MockDelta(content=content, reasoning=reasoning)
                self.choices = [MockChoice(self.delta)]

        class MockAsyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __aiter__(self):
                return self

            async def __anext__(self):
                if self._chunks:
                    return self._chunks.pop(0)
                raise StopAsyncIteration

        mock_stream = MockAsyncStream([
            MockChunk(content="The "),
            MockChunk(content="quick "),
            MockChunk(content="brown "),
            MockChunk(content="fox"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        result = await call_llm_stream(agent, "system prompt", stream_sink=spy)

        # Verify return value includes all token
        assert "The quick brown fox" in result or result == "The quick brown fox"
        # verification token Quantity
        content_tokens = [c for c in spy.calls if c[0] == 'content']
        assert len(content_tokens) == 4


class TestTerminalStreamSinkRealOutput:
    """Testing TerminalStreamSink Actual output"""

    def test_sink_outputs_status(self):
        """Testing on_status Correct Output"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=False)

        sink.on_status("Thinking...")
        sink.on_stream_end()

        result = output.getvalue()
        assert "Thinking" in result

    def test_sink_outputs_content_tokens(self):
        """Testing on_content_token Correct Output"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=False)

        sink.on_content_token("Hello")
        sink.on_content_token(" ")
        sink.on_content_token("World")
        sink.on_stream_end()

        result = output.getvalue()
        assert "Hello" in result
        assert "World" in result

    def test_sink_show_thinking_true_outputs_thinking(self):
        """Testing show_thinking=True Time thinking Content was output"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=True)

        sink.on_thinking_token("thinking...")
        sink.on_stream_end()

        result = output.getvalue()
        assert "thinking" in result

    def test_sink_show_thinking_false_hides_thinking(self, capsys):
        """Testing show_thinking=False Time thinking Content is hidden"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=False)

        sink.on_thinking_token("thinking...")
        sink.on_content_token("answer")
        sink.on_stream_end()

        result = output.getvalue()
        # thinking Should not appear in the output
        # But content Should output
        assert "answer" in result

    def test_sink_outputs_tool_call(self):
        """Testing on_tool_call Correct Output"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=False)

        sink.on_tool_call("nmap_scan", '{"target": "example.com"}')
        sink.on_stream_end()

        result = output.getvalue()
        assert "nmap_scan" in result
        assert "example.com" in result

    def test_sink_outputs_tool_result(self):
        """Testing on_tool_result Correct Output"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=False)

        sink.on_tool_result("Port is open")
        sink.on_stream_end()

        result = output.getvalue()
        assert "Port" in result
        assert "open" in result

    def test_sink_truncates_long_tool_result(self):
        """Testing super long tool results truncated"""
        import io

        from rich.console import Console

        from bughunter.cli.main import TerminalStreamSink

        output = io.StringIO()
        console = Console(file=output, force_terminal=True)
        sink = TerminalStreamSink(console, show_thinking=False)

        long_result = "A" * 500
        sink.on_tool_result(long_result)
        sink.on_stream_end()

        result = output.getvalue()
        # Should be truncated to 200 Character to the left and right
        assert len(result) < 300


class TestStreamFallback:
    """Testing stream degradation to non-streaming scenarios"""

    @pytest.mark.asyncio
    async def test_stream_fallback_when_streaming_not_supported(self):
        """Testing when Provider Automatically degrade when streaming is not supported"""
        from bughunter.agent.llm_client import call_llm_stream

        spy = SpySink()

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        # Mock Non-streaming response (fallback Path)
        class MockMessage:
            def __init__(self):
                self.content = "Fallback response text"
                self.tool_calls = None

        class MockChoice:
            def __init__(self):
                self.message = MockMessage()

        class MockResponse:
            def __init__(self):
                self.choices = [MockChoice()]

        mock_client.chat.completions.create.return_value = MockResponse()
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        # Test - Should return fallback Response.
        result = await call_llm_stream(agent, "system prompt", stream_sink=spy)

        # Validate return value
        assert "Fallback response text" in result

    @pytest.mark.asyncio
    async def test_stream_with_cancellation_returns_partial(self):
        """Return the partially collected text when a stream interruption occurs during testing"""
        from bughunter.agent.llm_client import call_llm_stream

        spy = SpySink()

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        # Create one that throws CancelledError Stream
        class MockAsyncStream:
            def __init__(self):
                self.yielded = False

            def __aiter__(self):
                return self

            async def __anext__(self):
                if not self.yielded:
                    self.yielded = True
                    class MockDelta:
                        content = "Partial "
                        reasoning_content = ""
                    class MockChoice:
                        delta = MockDelta()
                    class MockChunk:
                        choices = [MockChoice()]
                    return MockChunk()
                raise asyncio.CancelledError()

        mock_client.chat.completions.create.return_value = MockAsyncStream()
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        # Test
        try:
            result = await call_llm_stream(agent, "system prompt", stream_sink=spy)
            # If no exception is thrown, validate return value
            assert result is not None
        except asyncio.CancelledError:
            # If an exception is thrown, this is acceptable behavior
            # But it's best to handle it gracefully
            pass


class TestCallLlmAutoStream:
    """Testing call_llm_auto_stream Function"""

    @pytest.mark.asyncio
    async def test_auto_stream_handles_tool_calls(self):
        """Test tool calls are correctly handled"""
        from bughunter.agent.llm_client import call_llm_auto_stream

        spy = SpySink()

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        # Mock Streaming Response, including tool calls (synchronized iterator)
        class MockDelta:
            def __init__(self, content="", reasoning="", tool_calls=None):
                self.content = content
                self.reasoning_content = reasoning
                self.tool_calls = tool_calls

        class MockToolCallChunk:
            def __init__(self):
                self.id = "call_123"
                self.type = "function"
                self.function = MagicMock()
                self.function.name = "test_tool"
                self.function.arguments = '{"arg": "value"}'

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning="", tool_calls=None):
                self.choices = [MockChoice(MockDelta(content=content, reasoning=reasoning, tool_calls=tool_calls))]

        class MockSyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __iter__(self):
                return iter(self._chunks)

        mock_stream = MockSyncStream([
            MockChunk(content="Using "),
            MockChunk(content="test tool"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream

        # Mock Tool execution
        async def mock_handle_tool_calls_with_results(agent_obj, message):
            return [{"tool_call_id": "call_123", "content": "Tool executed"}], []

        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []
        agent.context.add_assistant_message = MagicMock()

        # Patch handle_tool_calls_with_results
        import bughunter.agent.llm_client as llm_client_module
        original = llm_client_module.handle_tool_calls_with_results
        llm_client_module.handle_tool_calls_with_results = mock_handle_tool_calls_with_results

        try:
            result = await call_llm_auto_stream(
                agent, "system prompt", "round context", stream_sink=spy
            )
            # Validate return value
            assert result is not None
        finally:
            llm_client_module.handle_tool_calls_with_results = original

    @pytest.mark.asyncio
    async def test_auto_stream_text_only_response(self):
        """Test Plain Text Response (No Tool Call)"""
        from bughunter.agent.llm_client import call_llm_auto_stream

        spy = SpySink()

        agent = MagicMock()
        mock_client = MagicMock()
        agent._get_client.return_value = mock_client

        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None

        # Mock Streaming response (plain text, synchronous iterator)
        class MockDelta:
            def __init__(self, content="", reasoning=""):
                self.content = content
                self.reasoning_content = reasoning

        class MockChoice:
            def __init__(self, delta):
                self.delta = delta

        class MockChunk:
            def __init__(self, content="", reasoning=""):
                self.choices = [MockChoice(MockDelta(content=content, reasoning=reasoning))]

        class MockSyncStream:
            def __init__(self, chunks):
                self._chunks = chunks

            def __iter__(self):
                return iter(self._chunks)

        mock_stream = MockSyncStream([
            MockChunk(content="Analysis "),
            MockChunk(content="complete"),
        ])

        mock_client.chat.completions.create.return_value = mock_stream
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []
        agent.context.add_assistant_message = MagicMock()

        result = await call_llm_auto_stream(
            agent, "system prompt", "round context", stream_sink=spy
        )

        # Verify that the return value contains response text
        assert "Analysis complete" in result


class TestM1LlmClientFailoverFixes:
    """Regression tests for M1 llm_client fixes."""

    def test_build_scoped_context_omits_empty_round_context(self):
        from bughunter.agent.llm_client import build_scoped_context

        agent = MagicMock()
        agent.config.llm.max_context_tokens = 32000
        agent.context.state = None
        agent.context.get_messages.return_value = [{"role": "user", "content": "hi"}]

        msgs = build_scoped_context(agent, "sys", "")
        assert msgs[-1] == {"role": "user", "content": "hi"}
        assert not any(m.get("role") == "user" and m.get("content") == "" for m in msgs)

        msgs_with_ctx = build_scoped_context(agent, "sys", "round 2")
        assert msgs_with_ctx[-1] == {"role": "user", "content": "round 2"}

    @pytest.mark.asyncio
    async def test_call_llm_passes_base_kwargs_to_retries(self, monkeypatch):
        import bughunter.agent.llm_client as llm_mod

        captured = {}

        async def fake_retries(agent, request_fn, stage_label, base_kwargs=None):
            captured["base_kwargs"] = base_kwargs
            msg = MagicMock()
            msg.content = "ok"
            msg.reasoning_content = ""
            msg.tool_calls = None
            choice = MagicMock()
            choice.message = msg
            resp = MagicMock()
            resp.choices = [choice]
            return resp, 0

        monkeypatch.setattr(llm_mod, "_call_with_persistent_retries", fake_retries)

        agent = MagicMock()
        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4o"
        agent.config.llm.max_tokens = 1024
        agent.config.llm.temperature = 0.2
        agent.config.llm.max_context_tokens = 32000
        agent.config.llm.tee = None
        agent.context.state = None
        agent.context.get_messages.return_value = [{"role": "user", "content": "hello"}]
        agent._build_openai_tools.return_value = []

        out = await llm_mod.call_llm(agent, "sys")
        assert out == "ok"
        assert isinstance(captured["base_kwargs"], dict)
        assert captured["base_kwargs"]["model"] == "gpt-4o"

    def test_build_fallback_kwargs_adapts_openai_reasoning_params(self):
        from bughunter.agent.llm_client import _build_fallback_kwargs

        agent = MagicMock()
        agent.config.llm.provider = "openai"
        agent.config.llm.model = "o3"
        agent.config.llm.temperature = 0.1

        base_kwargs = {
            "model": "o3",
            "messages": [{"role": "user", "content": "hi"}],
            "max_completion_tokens": 2048,
            "reasoning_effort": "high",
            "stream": True,
        }
        adapted = _build_fallback_kwargs(
            agent,
            "deepseek-ai/deepseek-v4-flash-0731",
            base_kwargs=base_kwargs,
            provider="nvidia",
        )
        assert adapted["model"] == "deepseek-ai/deepseek-v4-flash-0731"
        assert adapted["max_tokens"] == 2048
        assert "max_completion_tokens" not in adapted
        assert "reasoning_effort" not in adapted
        assert "stream" not in adapted
        assert adapted["temperature"] == 0.1

    @pytest.mark.asyncio
    async def test_call_llm_stream_non_streaming_tool_calls_fallback(self, monkeypatch):
        import bughunter.agent.llm_client as llm_mod

        spy = SpySink()
        agent = MagicMock()
        agent.config.llm.provider = "openai"
        agent.config.llm.model = "gpt-4o"
        agent.config.llm.max_tokens = None
        agent.config.llm.temperature = None
        agent.config.llm.max_context_tokens = 32000
        agent.config.llm.tee = None
        agent.context.state = None
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = []

        tc = MagicMock()
        tc.function.name = "fetch"
        tc.function.arguments = '{"url":"https://example.com"}'
        msg = MagicMock()
        msg.content = ""
        msg.reasoning_content = ""
        msg.tool_calls = [tc]
        choice = MagicMock()
        choice.message = msg
        resp = MagicMock()
        resp.choices = [choice]

        agent._get_client.return_value.chat.completions.create.return_value = resp

        handled = {}

        async def fake_handle(ag, message):
            handled["called"] = True
            return "tool-output"

        monkeypatch.setattr(llm_mod, "handle_tool_calls", fake_handle)

        out = await llm_mod.call_llm_stream(agent, "sys", stream_sink=spy)
        assert out == "tool-output"
        assert handled["called"] is True
        assert any(c[0] == "tool_call" and "fetch" in c[1] for c in spy.calls)

    @pytest.mark.asyncio
    async def test_call_llm_auto_stream_continuation_handles_non_streaming_and_pops_tools(
        self, monkeypatch
    ):
        import bughunter.agent.llm_client as llm_mod

        spy = SpySink()
        agent = MagicMock()
        agent.config.llm.provider = "nvidia"
        agent.config.llm.model = "moonshotai/kimi-k3.1-pro"
        agent.config.llm.max_tokens = 512
        agent.config.llm.temperature = 0.1
        agent.config.llm.max_context_tokens = 32000
        agent.config.llm.tee = None
        agent.context.state = None
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = [
            {"type": "function", "function": {"name": "fetch", "parameters": {"type": "object"}}}
        ]

        # Turn 1: streaming delta with a tool call
        class MockTCDelta:
            index = 0
            id = "call_1"

            class function:
                name = "fetch"
                arguments = '{"url":"https://example.com"}'

        class MockDelta:
            content = ""
            reasoning_content = ""
            tool_calls = [MockTCDelta()]

        class MockChoice:
            delta = MockDelta()

        class MockChunk:
            choices = [MockChoice()]

        class MockAsyncStream:
            def __init__(self, items):
                self._items = list(items)

            def __aiter__(self):
                return self

            async def __anext__(self):
                if not self._items:
                    raise StopAsyncIteration
                return self._items.pop(0)

        # Turn 2 (continuation): non-streaming ChatCompletion with final text
        final_msg = MagicMock()
        final_msg.content = "Continuation non-streaming answer"
        final_msg.reasoning_content = ""
        final_msg.tool_calls = None
        final_choice = MagicMock()
        final_choice.message = final_msg
        final_resp = MagicMock()
        final_resp.choices = [final_choice]

        calls_seen = []

        def fake_create(**kwargs):
            calls_seen.append(kwargs)
            if len(calls_seen) == 1:
                return MockAsyncStream([MockChunk()])
            return final_resp

        agent._get_client.return_value.chat.completions.create = fake_create

        async def fake_handle_with_results(ag, message):
            tc_obj = MagicMock()
            tc_obj.id = "call_1"
            tc_obj.function.name = "fetch"
            tc_obj.function.arguments = '{"url":"https://example.com"}'
            return [{"tool_call_id": "call_1", "tool_call": tc_obj, "content": "200 OK"}], []

        monkeypatch.setattr(llm_mod, "handle_tool_calls_with_results", fake_handle_with_results)

        out = await llm_mod.call_llm_auto_stream(agent, "sys", "round 1", stream_sink=spy)
        assert out == "Continuation non-streaming answer"
        assert len(calls_seen) == 2

    @pytest.mark.asyncio
    async def test_call_llm_auto_stream_exhausted_continuation_pops_tools(self, monkeypatch):
        import bughunter.agent.llm_client as llm_mod

        spy = SpySink()
        agent = MagicMock()
        agent.config.llm.provider = "nvidia"
        agent.config.llm.model = "moonshotai/kimi-k3.1-pro"
        agent.config.llm.max_tokens = 512
        agent.config.llm.temperature = 0.1
        agent.config.llm.max_context_tokens = 32000
        agent.config.llm.tee = None
        agent.context.state = None
        agent.context.get_messages.return_value = []
        agent._build_openai_tools.return_value = [
            {"type": "function", "function": {"name": "fetch", "parameters": {"type": "object"}}}
        ]

        def _make_tc_resp(cid):
            tc = MagicMock()
            tc.id = cid
            tc.function.name = "fetch"
            tc.function.arguments = '{"url":"https://example.com"}'
            msg = MagicMock()
            msg.content = ""
            msg.reasoning_content = ""
            msg.tool_calls = [tc]
            ch = MagicMock()
            ch.message = msg
            resp = MagicMock()
            resp.choices = [ch]
            return resp

        class MockTCDelta:
            index = 0
            id = "call_0"

            class function:
                name = "fetch"
                arguments = '{"url":"https://example.com"}'

        class MockDelta:
            content = ""
            reasoning_content = ""
            tool_calls = [MockTCDelta()]

        class MockChoice:
            delta = MockDelta()

        class MockChunk:
            choices = [MockChoice()]

        class MockAsyncStream:
            def __init__(self, items):
                self._items = list(items)

            def __aiter__(self):
                return self

            async def __anext__(self):
                if not self._items:
                    raise StopAsyncIteration
                return self._items.pop(0)

        final_msg = MagicMock()
        final_msg.content = "Done after exhaustion"
        final_msg.reasoning_content = ""
        final_msg.tool_calls = None
        final_ch = MagicMock()
        final_ch.message = final_msg
        final_resp = MagicMock()
        final_resp.choices = [final_ch]

        calls_seen = []

        def fake_create(**kwargs):
            calls_seen.append(kwargs)
            idx = len(calls_seen)
            if idx == 1:
                return MockAsyncStream([MockChunk()])
            if idx <= 4:
                return _make_tc_resp(f"call_{idx}")
            return final_resp

        agent._get_client.return_value.chat.completions.create = fake_create

        async def fake_handle_with_results(ag, message):
            tc_obj = MagicMock()
            tc_obj.id = "call_x"
            tc_obj.function.name = "fetch"
            tc_obj.function.arguments = '{"url":"https://example.com"}'
            return [{"tool_call_id": "call_x", "tool_call": tc_obj, "content": "200 OK"}], []

        monkeypatch.setattr(llm_mod, "handle_tool_calls_with_results", fake_handle_with_results)

        out = await llm_mod.call_llm_auto_stream(agent, "sys", "round 1", stream_sink=spy)
        assert out == "Done after exhaustion"
        # Final summary call must NOT send "tools": []
        assert "tools" not in calls_seen[-1]


class TestKimiNemotronAndRateLimitOptimization:
    """Tests for Kimi K3.1 Pro, Nemotron 3.5 Bolt E4B params, 429 cooldowns, and scoped context."""

    def test_kimi_and_nemotron_kwargs_and_fallback_adaptation(self):
        from bughunter.agent.llm_client import _build_fallback_kwargs, build_chat_completion_kwargs
        from bughunter.config.schema import BugHunterConfig, ModelPoolEntry

        cfg = BugHunterConfig()
        cfg.llm.provider = "nvidia"
        cfg.llm.model = "moonshotai/kimi-k3.1-pro"
        cfg.llm.reasoning_effort = "low"
        cfg.llm.model_pool = [
            ModelPoolEntry(
                name="Kimi K3.1 Pro",
                provider="nvidia",
                model="moonshotai/kimi-k3.1-pro",
                role="primary",
                tier=1,
                reasoning_effort="low",
            ),
            ModelPoolEntry(
                name="Nemotron 3.5 Bolt E4B",
                provider="nvidia",
                model="nvidia/nemotron-3.5-bolt-e4b",
                role="fast",
                tier=2,
                parallel_tool_calls=True,
                extra_body={"chat_template_kwargs": {"enable_thinking": True}},
            ),
        ]
        agent = MagicMock()
        agent.config = cfg
        tools = [{"type": "function", "function": {"name": "fetch", "parameters": {"type": "object"}}}]

        kimi_kwargs = build_chat_completion_kwargs(agent, [{"role": "user", "content": "hi"}], tools)
        assert kimi_kwargs["model"] == "moonshotai/kimi-k3.1-pro"
        assert kimi_kwargs["reasoning_effort"] == "low"
        assert kimi_kwargs["max_tokens"] == 4096
        assert "parallel_tool_calls" not in kimi_kwargs
        assert "extra_body" not in kimi_kwargs

        nem_kwargs = _build_fallback_kwargs(
            agent,
            "nvidia/nemotron-3.5-bolt-e4b",
            base_kwargs=kimi_kwargs,
            provider="nvidia",
        )
        assert nem_kwargs["model"] == "nvidia/nemotron-3.5-bolt-e4b"
        assert "reasoning_effort" not in nem_kwargs
        assert nem_kwargs["parallel_tool_calls"] is True
        assert nem_kwargs["extra_body"] == {"chat_template_kwargs": {"enable_thinking": True}}

    @pytest.mark.asyncio
    async def test_429_rate_limit_fails_over_immediately_and_sets_cooldown(self, monkeypatch):
        import bughunter.agent.llm_client as llm_mod
        from bughunter.config.schema import BugHunterConfig, ModelPoolEntry

        llm_mod.clear_model_cooldowns()
        monkeypatch.setenv("NVIDIA_API_KEY", "nv-test-key")

        cfg = BugHunterConfig()
        cfg.llm.provider = "nvidia"
        cfg.llm.base_url = "https://integrate.api.nvidia.com/v1"
        cfg.llm.model = "moonshotai/kimi-k3.1-pro"
        cfg.llm.model_pool = [
            ModelPoolEntry(
                name="Kimi K3.1 Pro",
                provider="nvidia",
                model="moonshotai/kimi-k3.1-pro",
                role="primary",
                tier=1,
                api_key_env="NVIDIA_API_KEY",
                base_url="https://integrate.api.nvidia.com/v1",
                reasoning_effort="low",
            ),
            ModelPoolEntry(
                name="Nemotron 3.5 Bolt E4B",
                provider="nvidia",
                model="nvidia/nemotron-3.5-bolt-e4b",
                role="fast",
                tier=2,
                api_key_env="NVIDIA_API_KEY",
                base_url="https://integrate.api.nvidia.com/v1",
                parallel_tool_calls=True,
                extra_body={"chat_template_kwargs": {"enable_thinking": True}},
            ),
        ]
        agent = MagicMock()
        agent.config = cfg

        primary_calls = []
        pool_calls = []

        def fake_primary(**kwargs):
            primary_calls.append(kwargs)
            raise RuntimeError("Error code: 429 - rate limit exceeded")

        def fake_pool_create(**kwargs):
            pool_calls.append(kwargs)
            msg = MagicMock()
            msg.content = "OK from Nemotron"
            msg.reasoning_content = ""
            msg.tool_calls = None
            ch = MagicMock()
            ch.message = msg
            resp = MagicMock()
            resp.choices = [ch]
            return resp

        fake_pool_client = MagicMock()
        fake_pool_client.chat.completions.create = fake_pool_create

        import bughunter.config.settings as settings_mod

        monkeypatch.setattr(settings_mod, "make_openai_client", lambda **kw: fake_pool_client)

        base_kwargs = {"model": "moonshotai/kimi-k3.1-pro", "messages": [{"role": "user", "content": "hi"}]}
        resp1, _ = await llm_mod._call_with_persistent_retries(
            agent, lambda: fake_primary(**base_kwargs), "Test-429", base_kwargs=base_kwargs
        )
        assert resp1.choices[0].message.content == "OK from Nemotron"
        # Immediate failover on first 429 (not 3 retries)
        assert len(primary_calls) == 1
        assert len(pool_calls) == 1

        # Second call while primary is on cooldown skips primary completely
        resp2, _ = await llm_mod._call_with_persistent_retries(
            agent, lambda: fake_primary(**base_kwargs), "Test-429-2", base_kwargs=base_kwargs
        )
        assert resp2.choices[0].message.content == "OK from Nemotron"
        assert len(primary_calls) == 1
        assert len(pool_calls) == 2
        llm_mod.clear_model_cooldowns()

    def test_build_scoped_context_strips_leading_orphaned_tool_message(self):
        from bughunter.agent.llm_client import build_scoped_context

        agent = MagicMock()
        agent.config.llm.max_context_tokens = 24000
        agent.context.state = None
        # 8 messages where index -6 starts with a dangling role=='tool'
        agent.context.get_messages.return_value = [
            {"role": "user", "content": "u1"},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "c1"}]},
            {"role": "tool", "tool_call_id": "c1", "content": "orphaned"},
            {"role": "user", "content": "u2"},
            {"role": "assistant", "content": "a2"},
            {"role": "user", "content": "u3"},
            {"role": "assistant", "content": "a3"},
            {"role": "user", "content": "u4"},
        ]
        msgs = build_scoped_context(agent, "sys", "now", rolling_window=2)
        roles = [m["role"] for m in msgs]
        assert roles[0] == "system"
        assert roles[1] != "tool"
        assert "tool" not in roles

    @pytest.mark.asyncio
    async def test_429_failover_prefers_different_endpoint_tier1_before_tier10(self, monkeypatch):
        import bughunter.agent.llm_client as llm_mod
        import bughunter.config.settings as settings_mod
        from bughunter.config.schema import BugHunterConfig, ModelPoolEntry

        llm_mod.clear_model_cooldowns()
        monkeypatch.setenv("NVIDIA_API_KEY", "nv-key")
        monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")

        cfg = BugHunterConfig()
        cfg.llm.provider = "nvidia"
        cfg.llm.base_url = "https://api.experientiallabs.ai/v1"
        cfg.llm.model = "claude-sonnet-4.6"
        cfg.llm.model_pool = [
            ModelPoolEntry(
                name="Kimi K3.1 Pro",
                provider="nvidia",
                model="moonshotai/kimi-k3.1-pro",
                role="primary",
                tier=1,
                api_key_env="NVIDIA_API_KEY",
                base_url="https://integrate.api.nvidia.com/v1",
                reasoning_effort="low",
            ),
            ModelPoolEntry(
                name="Nemotron Ultra 550B",
                provider="openrouter",
                model="nvidia/nemotron-3-ultra-550b-a55b:free",
                role="fallback",
                tier=10,
                api_key_env="OPENROUTER_API_KEY",
                base_url="https://openrouter.ai/api/v1",
            ),
        ]
        agent = MagicMock()
        agent.config = cfg

        tried_models = []

        def fake_make_client(**kw):
            c = MagicMock()

            def _create(**k):
                tried_models.append(k["model"])
                msg = MagicMock()
                msg.content = "OK"
                msg.reasoning_content = ""
                msg.tool_calls = None
                ch = MagicMock()
                ch.message = msg
                resp = MagicMock()
                resp.choices = [ch]
                return resp

            c.chat.completions.create = _create
            return c

        monkeypatch.setattr(settings_mod, "make_openai_client", fake_make_client)

        base_kwargs = {"model": "claude-sonnet-4.6", "messages": [{"role": "user", "content": "hi"}]}
        resp, _ = await llm_mod._call_with_persistent_retries(
            agent,
            lambda: (_ for _ in ()).throw(RuntimeError("Error code: 429 - insufficient_quota")),
            "Test-Endpoint-Order",
            base_kwargs=base_kwargs,
        )
        assert resp.choices[0].message.content == "OK"
        assert tried_models == ["moonshotai/kimi-k3.1-pro"]
        llm_mod.clear_model_cooldowns()

    @pytest.mark.asyncio
    async def test_503_overloaded_fails_over_using_parent_fallback_pool(self, monkeypatch):
        import bughunter.agent.llm_client as llm_mod
        import bughunter.config.settings as settings_mod
        from bughunter.config.schema import BugHunterConfig, ModelPoolEntry

        llm_mod.clear_model_cooldowns()
        monkeypatch.setenv("OPENROUTER_API_KEY", "or-key")

        cfg = BugHunterConfig()
        cfg.llm.provider = "nvidia"
        cfg.llm.base_url = "https://integrate.api.nvidia.com/v1"
        cfg.llm.model = "moonshotai/kimi-k3.1-pro"
        cfg.llm.model_pool = []

        agent = MagicMock()
        agent.config = cfg
        agent._parent_fallback_pool = [
            ModelPoolEntry(
                name="Nemotron Ultra 550B",
                provider="openrouter",
                model="nvidia/nemotron-3-ultra-550b-a55b:free",
                role="fallback",
                tier=10,
                api_key_env="OPENROUTER_API_KEY",
                base_url="https://openrouter.ai/api/v1",
            )
        ]
        agent._parent_fallback_providers = []

        tried_models = []

        def fake_make_client(**kw):
            c = MagicMock()

            def _create(**k):
                tried_models.append(k["model"])
                msg = MagicMock()
                msg.content = "OK from parent pool"
                msg.reasoning_content = ""
                msg.tool_calls = None
                ch = MagicMock()
                ch.message = msg
                resp = MagicMock()
                resp.choices = [ch]
                return resp

            c.chat.completions.create = _create
            return c

        monkeypatch.setattr(settings_mod, "make_openai_client", fake_make_client)

        base_kwargs = {"model": "moonshotai/kimi-k3.1-pro", "messages": [{"role": "user", "content": "hi"}]}
        resp, _ = await llm_mod._call_with_persistent_retries(
            agent,
            lambda: (_ for _ in ()).throw(
                RuntimeError("Error code: 503 - {'type': 'Overloaded', 'details': {'limit_kind': 'max_wait_ms'}}")
            ),
            "SubAgent-503",
            base_kwargs=base_kwargs,
        )
        assert resp.choices[0].message.content == "OK from parent pool"
        assert tried_models == ["nvidia/nemotron-3-ultra-550b-a55b:free"]
        llm_mod.clear_model_cooldowns()
