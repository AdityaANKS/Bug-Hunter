"""Offline mocked tests for Kali Sandbox lifecycle & SSH execution (no live Docker daemon)."""

from __future__ import annotations

import io
import sys
import types
from unittest.mock import MagicMock

import pytest

from bughunter.web.schemas import SandboxSessionView
from bughunter.web.services.sandbox_service import SandboxManager, SandboxSession
from bughunter.web.services.sandbox_ssh import CommandResult, ssh_check_ready, ssh_exec


def _install_fake_paramiko(monkeypatch, fake_client_factory):
    class FakeAuthException(Exception):
        pass

    class FakeAutoAddPolicy:
        pass

    fake_mod = types.SimpleNamespace(
        SSHClient=fake_client_factory,
        AutoAddPolicy=FakeAutoAddPolicy,
        AuthenticationException=FakeAuthException,
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake_mod)
    return fake_mod


class TestSandboxServiceOffline:
    def test_sandbox_session_to_dict_and_schema_include_error_message(self):
        sess = SandboxSession(session_id="s1", status="error", error_message="daemon offline")
        data = sess.to_dict()
        assert data["error_message"] == "daemon offline"

        view = SandboxSessionView(**data)
        assert view.error_message == "daemon offline"

    @pytest.mark.asyncio
    async def test_start_sandbox_binds_loopback_and_succeeds(self, monkeypatch):
        run_calls: list[dict] = []

        fake_container = MagicMock()
        fake_container.short_id = "abc123def456"
        fake_container.attrs = {
            "NetworkSettings": {"Ports": {"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "22222"}]}}
        }

        fake_docker = MagicMock()
        fake_docker.containers.get.side_effect = RuntimeError("not found")

        def fake_run(image, **kwargs):
            run_calls.append({"image": image, **kwargs})
            return fake_container

        fake_docker.containers.run.side_effect = fake_run

        mgr = SandboxManager()
        monkeypatch.setattr(mgr, "_get_docker", lambda: fake_docker)
        monkeypatch.setattr(
            "bughunter.web.services.sandbox_service.ssh_check_ready",
            lambda host, port, user, password: True,
        )

        session = await mgr.start_sandbox(session_id="test_loopback", start_reaper=False)
        assert session.status == "running"
        assert session.ssh_port == 22222
        assert session.error_message is None
        assert len(run_calls) == 1
        assert run_calls[0]["ports"] == {"22/tcp": ("127.0.0.1", None)}

    @pytest.mark.asyncio
    async def test_start_sandbox_cleans_up_container_when_ssh_not_ready(self, monkeypatch):
        fake_container = MagicMock()
        fake_container.short_id = "deadbeef"
        fake_container.attrs = {
            "NetworkSettings": {"Ports": {"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "22223"}]}}
        }

        fake_docker = MagicMock()
        fake_docker.containers.get.side_effect = RuntimeError("not found")
        fake_docker.containers.run.return_value = fake_container

        mgr = SandboxManager()
        monkeypatch.setattr(mgr, "_get_docker", lambda: fake_docker)
        monkeypatch.setattr(
            "bughunter.web.services.sandbox_service.ssh_check_ready",
            lambda host, port, user, password: False,
        )

        session = await mgr.start_sandbox(session_id="fail_ssh", start_reaper=False)
        assert session.status == "error"
        assert session.error_message == "SSH not ready after retries"
        fake_container.stop.assert_called_once()
        fake_container.remove.assert_called_once_with(force=True)

    @pytest.mark.asyncio
    async def test_start_sandbox_cleans_up_container_when_port_missing(self, monkeypatch):
        fake_container = MagicMock()
        fake_container.short_id = "noport"
        fake_container.attrs = {"NetworkSettings": {"Ports": {}}}

        fake_docker = MagicMock()
        fake_docker.containers.get.side_effect = RuntimeError("not found")
        fake_docker.containers.run.return_value = fake_container

        mgr = SandboxManager()
        monkeypatch.setattr(mgr, "_get_docker", lambda: fake_docker)

        session = await mgr.start_sandbox(session_id="no_port", start_reaper=False)
        assert session.status == "error"
        assert "no SSH port mapping" in (session.error_message or "")
        fake_container.stop.assert_called_once()
        fake_container.remove.assert_called_once_with(force=True)

    def test_stop_all_cleans_running_and_errored_tracked_containers(self, monkeypatch):
        fake_docker = MagicMock()
        fake_container = MagicMock()
        fake_docker.containers.get.return_value = fake_container

        mgr = SandboxManager()
        monkeypatch.setattr(mgr, "_get_docker", lambda: fake_docker)

        mgr._sessions["s_run"] = SandboxSession(
            session_id="s_run", status="running", container_name="bughunter-sandbox-s_run"
        )
        mgr._sessions["s_err"] = SandboxSession(
            session_id="s_err", status="error", container_name="bughunter-sandbox-s_err"
        )

        mgr.stop_all()
        assert mgr._sessions["s_run"].status == "stopped"
        assert mgr._sessions["s_err"].status == "stopped"
        assert fake_container.remove.call_count == 2

    @pytest.mark.asyncio
    async def test_execute_command_runs_ssh_exec(self, monkeypatch):
        mgr = SandboxManager()
        mgr._sessions["s1"] = SandboxSession(
            session_id="s1", status="running", host="127.0.0.1", ssh_port=2222
        )
        monkeypatch.setattr(
            "bughunter.web.services.sandbox_service.ssh_exec",
            lambda host, port, user, password, cmd, timeout=30: CommandResult(
                stdout="uid=1000(agentuser)\n", stderr="", exit_code=0, duration_ms=12
            ),
        )
        res = await mgr.execute_command("s1", "id")
        assert res is not None
        assert res.exit_code == 0
        assert "agentuser" in res.stdout


class TestSandboxSSHOffline:
    def test_ssh_exec_closes_stdin_and_reads_large_concurrent_streams(self, monkeypatch):
        big_out = b"A" * (100 * 1024)
        big_err = b"E" * (100 * 1024)

        stdin_mock = MagicMock()
        stdout_buf = io.BytesIO(big_out)
        stderr_buf = io.BytesIO(big_err)
        channel_mock = MagicMock()
        channel_mock.recv_exit_status.return_value = 0
        stdout_buf.channel = channel_mock  # type: ignore[attr-defined]

        client_instance = MagicMock()
        client_instance.exec_command.return_value = (stdin_mock, stdout_buf, stderr_buf)

        _install_fake_paramiko(monkeypatch, lambda: client_instance)

        res = ssh_exec("127.0.0.1", 2222, "agentuser", "pass", "echo test", timeout=10)
        stdin_mock.close.assert_called_once()
        client_instance.close.assert_called_once()
        assert res.exit_code == 0
        assert len(res.stdout) == 100 * 1024
        assert len(res.stderr) == 100 * 1024
        assert res.truncated is False

    def test_ssh_exec_marks_truncated_over_max_output(self, monkeypatch):
        huge = b"X" * (300 * 1024)
        stdin_mock = MagicMock()
        stdout_buf = io.BytesIO(huge)
        stderr_buf = io.BytesIO(b"")
        channel_mock = MagicMock()
        channel_mock.recv_exit_status.return_value = 0
        stdout_buf.channel = channel_mock  # type: ignore[attr-defined]

        client_instance = MagicMock()
        client_instance.exec_command.return_value = (stdin_mock, stdout_buf, stderr_buf)
        _install_fake_paramiko(monkeypatch, lambda: client_instance)

        res = ssh_exec("127.0.0.1", 2222, "agentuser", "pass", "cat big", timeout=10)
        assert res.exit_code == 0
        assert res.truncated is True
        assert len(res.stdout) == 256 * 1024

    def test_ssh_check_ready_closes_client_on_every_retry(self, monkeypatch):
        created_clients: list[MagicMock] = []
        attempts = 0

        def make_client():
            nonlocal attempts
            attempts += 1
            c = MagicMock()
            if attempts < 3:
                c.connect.side_effect = ConnectionRefusedError("not ready")
            created_clients.append(c)
            return c

        _install_fake_paramiko(monkeypatch, make_client)
        ok = ssh_check_ready("127.0.0.1", 2222, "agentuser", "pass", retries=4, delay=0.0)
        assert ok is True
        assert len(created_clients) == 3
        for c in created_clients:
            c.close.assert_called_once()
