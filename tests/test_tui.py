"""Headless Textual TUI and TUI helper regression tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from bughunter.cli import tui as tui_mod
from bughunter.cli import tui_textual
from bughunter.config.schema import BugHunterConfig


def _make_session(
    *,
    target: str = "https://example.com",
    mode: str = "standard",
    config: BugHunterConfig | None = None,
) -> dict[str, Any]:
    return {
        "config": config or BugHunterConfig(),
        "state": tui_mod.TuiState(target=target, mode=mode),  # type: ignore[arg-type]
        "launcher": lambda draft: None,
        "_action": None,
        "_prompt": None,
        "_message": "",
        "_launch": False,
    }


class TestTuiI18nAndBudget:
    """Verify i18n keys and /budget slash handler."""

    def test_i18n_contains_slash_budget(self):
        i18n_dir = Path(__file__).resolve().parents[1] / "bughunter" / "i18n"
        en_data = json.loads((i18n_dir / "en.json").read_text(encoding="utf-8"))
        zh_data = json.loads((i18n_dir / "zh.json").read_text(encoding="utf-8"))
        assert "tui.slash_budget" in en_data
        assert "tui.slash_budget" in zh_data
        assert "budget" in tui_mod.SLASH_COMMANDS

    def test_textual_budget_handler_sets_and_resets_budget(self):
        session = _make_session()
        tui_textual._dispatch(session, "/budget 30")
        assert session["config"].session.scan_time_budget == 30
        assert "30 min" in session["_prompt"][1]

        tui_textual._dispatch(session, "/budget")
        assert "30 min" in session["_prompt"][1]

        tui_textual._dispatch(session, "/budget off")
        assert session["config"].session.scan_time_budget == 0
        assert "disabled" in session["_prompt"][1]


class TestTuiLauncher:
    """Verify _default_launcher avoids Typer OptionInfo leaks."""

    @pytest.mark.parametrize("command", ["recon", "scan", "persistent", "run"])
    def test_default_launcher_passes_prompt_none(self, monkeypatch, command: str):
        import bughunter.cli.main as cli_main

        captured: dict[str, Any] = {}

        def fake_cmd(**kwargs: Any) -> None:
            captured.update(kwargs)

        monkeypatch.setattr(cli_main, command, fake_cmd)
        draft = tui_mod.TuiTaskDraft(command=command, target="https://example.com")  # type: ignore[arg-type]
        tui_mod._default_launcher(draft)

        assert "prompt" in captured
        assert captured["prompt"] is None
        assert captured["target"] == "https://example.com"


class TestTuiTextualPilot:
    """Headless Textual pilot tests for BugHunterApp."""

    @pytest.mark.asyncio
    async def test_quit_sets_action_quit_and_exits(self):
        session = _make_session()
        app = tui_textual.BugHunterApp(session)
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.screen.query_one("#cmd-input")
            inp.value = "/quit"
            await pilot.pause()
            await pilot.press("enter")  # closes palette autocomplete
            await pilot.press("enter")  # submits /quit
            await pilot.pause()
        assert session["_action"] == "quit"

    @pytest.mark.asyncio
    async def test_deep_mode_run_confirmation_launches_execution(self, monkeypatch):
        session = _make_session(target="https://example.com", mode="deep")
        launched: list[Any] = []

        def fake_start(self, draft=None, *, continuing=False, nl_text=None):
            launched.append(draft or tui_mod._draft_from_state(self._s["state"]))

        monkeypatch.setattr(tui_textual.DashboardScreen, "_start_execution", fake_start)

        app = tui_textual.BugHunterApp(session)
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.screen.query_one("#cmd-input")
            inp.value = "/run"
            await pilot.pause()
            await pilot.press("enter")  # closes palette autocomplete
            await pilot.press("enter")  # submits /run
            await pilot.pause()

            popup = app.screen.query_one(tui_textual.SecondaryPopup)
            assert popup.has_class("open")
            await pilot.press("y")
            await pilot.pause()

        assert len(launched) == 1
        assert launched[0].command == "scan"
        assert launched[0].target == "https://example.com"

    @pytest.mark.asyncio
    async def test_sandbox_start_and_exec_inside_active_event_loop(self, monkeypatch):
        import bughunter.agent.builtin_tools as builtin_tools

        fake_session = MagicMock()
        fake_session.session_id = "default"
        fake_session.status = "running"
        fake_session.container_name = "kali-test"
        fake_session.ssh_port = 2222

        fake_exec_result = MagicMock()
        fake_exec_result.exit_code = 0
        fake_exec_result.stdout = "uid=0(root)"
        fake_exec_result.stderr = ""

        fake_manager = MagicMock()
        fake_manager.list_sessions.return_value = [fake_session]
        fake_manager.start_sandbox = AsyncMock(return_value=fake_session)
        fake_manager.execute_command = AsyncMock(return_value=fake_exec_result)
        fake_manager.stop_sandbox.return_value = True

        monkeypatch.setattr(builtin_tools, "_get_sandbox_manager", lambda: fake_manager)

        session = _make_session()
        app = tui_textual.BugHunterApp(session)
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.screen.query_one("#cmd-input")

            # /sandbox start must run via Textual async worker without asyncio.run() error
            inp.value = "/sandbox start"
            await pilot.press("enter")
            await pilot.pause(0.1)

            popup = app.screen.query_one(tui_textual.SecondaryPopup)
            assert popup.has_class("open")
            desc = str(popup.query_one("#popup-desc").render())
            assert "kali-test" in desc
            await pilot.press("enter")
            await pilot.pause()

            # /sandbox id must also run cleanly inside Textual's active loop
            inp.value = "/sandbox id"
            await pilot.press("enter")
            await pilot.pause(0.1)
            desc2 = str(popup.query_one("#popup-desc").render())
            assert "uid=0(root)" in desc2

        fake_manager.start_sandbox.assert_awaited()
        fake_manager.execute_command.assert_awaited_once_with(
            builtin_tools._SANDBOX_SESSION_ID, "id", timeout=60
        )

    @pytest.mark.asyncio
    async def test_language_switch_recompose_has_no_unawaited_coroutine_warning(
        self, monkeypatch, recwarn
    ):
        monkeypatch.setattr(tui_textual, "save_config", lambda cfg: None)
        session = _make_session()
        app = tui_textual.BugHunterApp(session)
        async with app.run_test() as pilot:
            await pilot.pause()
            inp = app.screen.query_one("#cmd-input")
            inp.value = "/language en"
            await pilot.press("enter")
            await pilot.pause(0.15)
            dash = app.screen.query_one("#dashboard")
            assert dash.content != ""

        unawaited = [
            w for w in recwarn if "was never awaited" in str(w.message)
        ]
        assert unawaited == []

    @pytest.mark.asyncio
    async def test_bg_fetch_uses_call_from_thread_safely(self, monkeypatch):
        monkeypatch.setattr(
            tui_textual,
            "fetch_provider_models",
            lambda base_url, api_key: ["model-a", "model-b"],
        )
        session = _make_session()
        session["config"].llm.base_url = "https://example.invalid/v1"
        session["config"].llm.api_key = "sk-test"
        session["_fetch_models_args"] = ("https://example.invalid/v1", "sk-test")

        loaded: list[list[str]] = []
        tui_textual._set_prompt(
            session,
            "loading",
            "Fetching models...",
            lambda models: loaded.append(models),
        )

        app = tui_textual.BugHunterApp(session)
        async with app.run_test() as pilot:
            await pilot.pause()
            popup = app.screen.query_one(tui_textual.SecondaryPopup)
            popup.show_for_prompt(session)
            await pilot.pause(0.15)

        assert loaded == [["model-a", "model-b"]]

    @pytest.mark.asyncio
    async def test_pt_cmd_sandbox_safe_inside_running_loop(self, monkeypatch):
        import bughunter.agent.builtin_tools as builtin_tools

        fake_session = MagicMock()
        fake_session.status = "running"
        fake_session.container_name = "kali-pt"
        fake_session.ssh_port = 2223

        fake_manager = MagicMock()
        fake_manager.start_sandbox = AsyncMock(return_value=fake_session)
        monkeypatch.setattr(builtin_tools, "_get_sandbox_manager", lambda: fake_manager)

        assert asyncio.get_running_loop() is not None
        session = _make_session()
        tui_mod._cmd_sandbox(session, "start")
        assert session["_prompt"][0] == "message"
        assert "kali-pt" in session["_prompt"][1]
