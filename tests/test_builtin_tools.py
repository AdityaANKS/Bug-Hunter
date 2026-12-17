import json


class DummyRuntime:
    def __init__(self):
        self.python_timeout_rounds = 0


class DummySession:
    def __init__(self, target="https://example.com"):
        self.target = target
        from bughunter.agent.context import TaskConstraints

        self.task_constraints = TaskConstraints()


class DummySafety:
    def __init__(self):
        self.enable_python_execute = True
        self.python_execute_restricted = False
        self.python_execute_mode = "trusted-local"
        self.python_execute_max_lines = 50
        self.python_execute_show_warning = False
        self.python_execute_max_output_chars = 8000
        self.python_execute_audit_enabled = True


class DummyConfig:
    def __init__(self):
        self.safety = DummySafety()


class DummyAgent:
    def __init__(self):
        self.config = DummyConfig()
        self.runtime = DummyRuntime()
        self.session_state = DummySession()
        self.mcp_manager = None


class TestBuiltinPythonExecute:
    async def test_safe_mode_blocks_network_access(self, monkeypatch, tmp_path):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.config.safety.python_execute_mode = "safe"
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        result = await builtin_tools.execute_python(
            agent,
            {
                "code": "import requests\nprint(requests.get('https://example.com').status_code)",
                "purpose": "recon",
            },
        )
        assert "safe mode blocked operation" in result

    async def test_lab_mode_blocks_subprocess(self, monkeypatch):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.config.safety.python_execute_mode = "lab"
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import subprocess\nprint('x')", "purpose": "local helper"},
        )
        assert "lab mode blocked operation" in result

    async def test_trusted_local_allows_basic_code(self, monkeypatch):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.config.safety.python_execute_mode = "trusted-local"
        monkeypatch.setattr(builtin_tools, "_write_python_audit", lambda *args, **kwargs: None)

        result = await builtin_tools.execute_python(
            agent,
            {"code": "print('ok')", "purpose": "demo"},
        )
        assert "ok" in result

    async def test_audit_writer_emits_jsonl(self, monkeypatch, tmp_path):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()

        monkeypatch.setattr(
            "bughunter.config.settings.PYTHON_EXECUTE_AUDIT_FILE",
            tmp_path / "python_execute_audit.jsonl",
        )
        monkeypatch.setattr("bughunter.config.settings.ensure_dirs", lambda: None)

        builtin_tools._write_python_audit(
            agent,
            purpose="demo",
            code="print('x')",
            mode="safe",
            outcome="blocked",
            blocked_reason="requests",
        )

        content = (tmp_path / "python_execute_audit.jsonl").read_text(encoding="utf-8").strip()
        record = json.loads(content)
        assert record["mode"] == "safe"
        assert record["outcome"] == "blocked"
        assert record["blocked_reason"] == "requests"


class TestBuiltinMcpExecution:
    async def test_execute_loads_secknowledge_reference(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        result = await builtin_tools.execute_mcp_tool(
            agent,
            "load_skill_reference",
            {
                "skill_name": "secknowledge-skill",
                "reference_name": "web-sqli.md",
            },
        )

        assert "SQL" in result or "sql" in result or "Reference document not found" in result or "not found" in result.lower()

    async def test_execute_mcp_tool_includes_structured_content_summary(self):
        import bughunter.agent.builtin_tools as builtin_tools

        class DummyMcpManager:
            async def call_tool(self, tool_name, args):
                return {
                    "ok": True,
                    "content": "navigated to page",
                    "structured_content": {"url": "https://example.com", "status": "ok"},
                }

        agent = DummyAgent()
        agent.mcp_manager = DummyMcpManager()

        result = await builtin_tools.execute_mcp_tool(
            agent, "navigate", {"url": "https://example.com"}
        )
        assert "navigated to page" in result
        assert "[structured]" in result
        assert '"status": "ok"' in result

    async def test_execute_fetch_blocks_tool_level_exploit_when_only_recon_allowed(self):
        import bughunter.agent.builtin_tools as builtin_tools

        class DummyMcpManager:
            async def call_tool(self, tool_name, args):
                return {"ok": True, "content": "should not run", "structured_content": {}}

        agent = DummyAgent()
        agent.mcp_manager = DummyMcpManager()
        agent.session_state.task_constraints.allowed_actions = ["recon"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "fetch",
            {"url": "https://example.com/login?id=1' OR 1=1--", "method": "GET"},
        )
        assert "constraint_violation" in result
        assert "tool 'fetch'" in result

    async def test_execute_python_blocks_tool_level_exploit_when_only_recon_allowed(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_actions = ["recon"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_mcp_tool(
            agent,
            "python_execute",
            {"code": "import requests\nrequests.get('https://example.com/admin?cmd=whoami')"},
        )
        assert "constraint_violation" in result
        assert "tool 'python_execute'" in result

    async def test_execute_python_blocks_blocked_host(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.blocked_hosts = ["example.com"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import requests\nrequests.get('https://example.com/admin')"},
        )
        assert "constraint_violation" in result
        assert "Host example.com" in result

    async def test_execute_python_allows_in_scope_host_with_port(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["localhost"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import requests\nrequests.get('http://localhost:3000/home')"},
        )
        assert "constraint_violation" not in result

    async def test_execute_python_blocks_out_of_scope_host_with_port(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["localhost"]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_python(
            agent,
            {"code": "import requests\nrequests.get('http://evil.example:8080/x')"},
        )
        assert "constraint_violation" in result
        assert "Host evil.example" in result

    async def test_execute_nmap_blocks_out_of_scope_port(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_ports = [443]
        agent.session_state.task_constraints.strict_mode = True

        result = await builtin_tools.execute_nmap(
            agent,
            {"target": "example.com", "ports": "80", "scan_type": "tcp"},
        )
        assert "constraint_violation" in result
        assert "80" in result
        assert "443" in result


class TestM1SecurityHardeningAndToolWrappers:
    """Regression tests for Jina API key removal, sandbox wrapper constraints/quoting, lighthouse, and subagent findings."""

    async def test_jina_no_hardcoded_key_and_fails_cleanly_without_env(self, monkeypatch):
        from pathlib import Path

        import bughunter.agent.jina_reader as jina_reader

        src = Path(jina_reader.__file__).read_text(encoding="utf-8")
        assert "_DEFAULT_API_KEY" not in src
        assert "jina_06fe07" not in src

        monkeypatch.delenv("JINA_API_KEY", raising=False)
        res_read = await jina_reader.web_read("https://example.com")
        res_search = await jina_reader.web_search("cve")
        res_ground = await jina_reader.web_ground("test")
        for res in (res_read, res_search, res_ground):
            assert "JINA_API_KEY" in res

    async def test_jina_web_read_enforces_host_constraints(self, monkeypatch):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["example.com"]
        agent.session_state.task_constraints.strict_mode = True

        res = await builtin_tools.execute_mcp_tool(
            agent, "web_read", {"url": "https://evil.example/secret"}
        )
        assert "constraint_violation" in res
        assert "evil.example" in res

    async def test_sandbox_wrappers_enforce_constraints_and_shlex_quote(self, monkeypatch):
        import shlex

        import bughunter.agent.builtin_tools as builtin_tools

        captured_cmds: list[str] = []

        async def fake_run_sandbox(agent, cmd, timeout=180):
            captured_cmds.append(cmd)
            return f"ran: {cmd}"

        monkeypatch.setattr(builtin_tools, "_run_sandbox_tool", fake_run_sandbox)

        # Out-of-scope agent
        blocked_agent = DummyAgent()
        blocked_agent.session_state.task_constraints.allowed_hosts = ["example.com"]
        blocked_agent.session_state.task_constraints.allowed_ports = [443]
        blocked_agent.session_state.task_constraints.strict_mode = True

        assert "constraint_violation" in await builtin_tools.execute_nuclei(
            blocked_agent, {"target": "https://evil.com"}
        )
        assert "constraint_violation" in await builtin_tools.execute_sqlmap(
            blocked_agent, {"url": "https://evil.com/?id=1"}
        )
        assert "constraint_violation" in await builtin_tools.execute_ffuf(
            blocked_agent, {"url": "https://evil.com/FUZZ"}
        )
        assert "constraint_violation" in await builtin_tools.execute_xss_scan(
            blocked_agent, {"url": "https://evil.com/?q=1"}
        )
        assert "constraint_violation" in await builtin_tools.execute_crawl_urls(
            blocked_agent, {"target": "https://evil.com"}
        )
        assert "constraint_violation" in await builtin_tools.execute_param_discover(
            blocked_agent, {"url": "https://evil.com/api"}
        )
        assert "constraint_violation" in await builtin_tools.execute_httpx_probe(
            blocked_agent, {"targets": ["https://evil.com"]}
        )
        assert "constraint_violation" in await builtin_tools.execute_httpx_probe(
            blocked_agent, {"targets": ["https://example.com"], "ports": "8080"}
        )
        assert "constraint_violation" in await builtin_tools.execute_wpscan(
            blocked_agent, {"url": "https://evil.com"}
        )
        assert "constraint_violation" in await builtin_tools.execute_brute_force(
            blocked_agent,
            {"url": "https://evil.com/login", "password_field": "pw", "passwords": ["a"]},
        )
        assert "constraint_violation" in await builtin_tools.execute_kali_sandbox(
            blocked_agent, {"command": "curl https://evil.com/admin"}
        )

        # In-scope agent with shell injection characters -> must be shlex.quoted
        ok_agent = DummyAgent()
        ok_agent.session_state.task_constraints.allowed_hosts = ["example.com"]
        ok_agent.session_state.task_constraints.strict_mode = True

        inj = "https://example.com/?q=1;id$(whoami)"
        await builtin_tools.execute_nuclei(ok_agent, {"target": inj, "tags": "xss;id"})
        await builtin_tools.execute_sqlmap(ok_agent, {"url": inj, "data": "a=1;id", "cookie": "c=1`id`"})
        await builtin_tools.execute_ffuf(ok_agent, {"url": inj, "headers": "X-A: 1;id"})
        await builtin_tools.execute_xss_scan(ok_agent, {"url": inj, "custom_payload": "<script>;id"})
        await builtin_tools.execute_crawl_urls(ok_agent, {"target": inj, "include_wayback": True})
        await builtin_tools.execute_param_discover(ok_agent, {"url": inj, "headers": '{"X": "1;id"}'})
        await builtin_tools.execute_httpx_probe(ok_agent, {"targets": ["https://example.com/?a=1;id"]})
        await builtin_tools.execute_wpscan(ok_agent, {"url": inj, "api_token": "tok;id"})

        assert len(captured_cmds) == 9  # 8 tools, crawl_urls emits 2 (katana + gau)
        assert shlex.quote(inj) in captured_cmds[0]
        assert shlex.quote("xss;id") in captured_cmds[0]
        assert shlex.quote("a=1;id") in captured_cmds[1]
        assert shlex.quote("https://example.com/?a=1;id") in captured_cmds[7]
        assert "printf '%s\\n'" in captured_cmds[7]
        assert shlex.quote("tok;id") in captured_cmds[8]

    async def test_lighthouse_constraints_no_shell_true_and_vulnerability_finding(
        self, monkeypatch, tmp_path
    ):
        import bughunter.tools.lighthouse as lh
        from bughunter.agent.context import SessionState

        agent = DummyAgent()
        agent.session_state = SessionState(target="https://example.com")
        agent.session_state.task_constraints.allowed_hosts = ["example.com"]
        agent.session_state.task_constraints.allowed_ports = [443]
        agent.session_state.task_constraints.strict_mode = True

        blocked = await lh.execute_lighthouse(agent, {"url": "https://evil.com/"})
        assert "constraint_violation" in blocked

        blocked_port = await lh.execute_lighthouse(agent, {"url": "http://example.com/"})
        assert "constraint_violation" in blocked_port

        seen_shell_args = []

        def fake_subprocess_run(cmd, **kwargs):
            seen_shell_args.append(kwargs.get("shell"))
            out_arg = next(a for a in cmd if a.startswith("--output-path="))
            base = out_arg.split("=", 1)[1]
            report_payload = {
                "fetchTime": "2026-12-09T00:00:00Z",
                "lighthouseVersion": "12.0.0",
                "categories": {"performance": {"score": 0.9}},
                "audits": {
                    "is-on-https": {"score": 0},
                    "csp-xss": {"score": 0, "description": "Missing CSP"},
                },
            }
            with open(f"{base}.report.json", "w", encoding="utf-8") as fh:
                json.dump(report_payload, fh)
            return type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        monkeypatch.setattr(lh.subprocess, "run", fake_subprocess_run)
        summary = await lh.execute_lighthouse(agent, {"url": "https://example.com"})
        assert "Google Lighthouse Audit" in summary
        assert seen_shell_args == [False]
        assert len(agent.session_state.findings) == 2
        for f in agent.session_state.findings:
            assert f.severity in ("High", "Medium", "Low", "Info", "Critical")
            assert "https://example.com" in f.description
            assert "lighthouse" in f.evidence

    async def test_spawn_subagents_uses_session_add_finding(self):
        import bughunter.agent.builtin_tools as builtin_tools
        from bughunter.agent.context import VulnerabilityFinding

        class SpySession:
            def __init__(self):
                self.findings = []
                self.add_calls = 0

            def add_finding(self, finding):
                self.add_calls += 1
                self.findings.append(finding)
                return True

        class DummySubMgr:
            def set_target(self, target):
                pass

            async def spawn(self, tasks):
                f = VulnerabilityFinding(
                    title="SQLi",
                    severity="High",
                    vuln_type="SQLi",
                    description="on https://example.com",
                    evidence="id=1",
                )
                return [type("Res", (), {"findings": [f], "facts": [], "agent_id": "a1", "model_name": "m1"})()]

            def format_results_for_agent(self, results):
                return "done"

        agent = DummyAgent()
        agent.session_state = SpySession()
        agent.sub_agent_manager = DummySubMgr()
        agent.context = None

        out = await builtin_tools._execute_spawn_subagents(
            agent, {"tasks": [{"task": "check sqli"}]}
        )
        assert out == "done"
        assert agent.session_state.add_calls == 1
        assert len(agent.session_state.findings) == 1

    async def test_execute_httpx_probe_strips_quoted_ports(self, monkeypatch):
        from bughunter.agent import builtin_tools
        from bughunter.config.schema import BugHunterConfig

        captured_cmds = []

        async def fake_run_sandbox(agent, cmd, timeout=120):
            captured_cmds.append(cmd)
            return "[sandbox] ok"

        monkeypatch.setattr(builtin_tools, "_run_sandbox_tool", fake_run_sandbox)

        agent = type(
            "A",
            (),
            {
                "config": BugHunterConfig(),
                "context": type("C", (), {"state": type("S", (), {"task_constraints": None})()})(),
            },
        )()

        out = await builtin_tools.execute_httpx_probe(
            agent, {"targets": ["rrce.org"], "ports": '"80,443"'}
        )
        assert out == "[sandbox] ok"
        assert captured_cmds
        assert "-p 80,443" in captured_cmds[0]
