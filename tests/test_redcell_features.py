"""Regression and feature tests for REDCELL-derived improvements in BugHunter."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from bughunter.agent.context import ContextManager, SessionState, VulnerabilityFinding
from bughunter.agent.noise_governor import NoiseGovernor
from bughunter.agent.pricing import estimate_cost, record_llm_usage
from bughunter.agent.prompt_context import build_round_context
from bughunter.agent.runtime_state import RuntimeState
from bughunter.agent.scope_guard import (
    as_ip,
    hosts_in_command,
    in_scope,
    is_destructive_command,
    target_host,
)
from bughunter.agent.tool_parsers import (
    build_msf_run,
    build_msf_search,
    parse_ffuf_json,
    parse_gobuster_text,
    parse_msf_search,
    parse_nmap_xml_structured,
    parse_nuclei_jsonl,
    resolve_cvss,
    valid_msf_module,
)
from bughunter.config.schema import BugHunterConfig
from bughunter.report.filter import humanize_prose
from bughunter.report.generator import generate_report
from bughunter.report.sarif import build_sarif
from bughunter.swarm.safety import ScopeGuard
from bughunter.target_state.store import (
    merge_target_findings,
    save_target_state,
    triage_target_finding,
)


class _DummyAgent:
    def __init__(self, target: str = "https://example.com") -> None:
        self.config = BugHunterConfig()
        self.context = ContextManager()
        self.context.state.target = target
        self.runtime = RuntimeState()

    @property
    def session_state(self) -> SessionState:
        return self.context.state

    def push_steer(self, message: str) -> None:
        self.runtime.push_steer(message)


class TestScopeGuardAndDestructive:
    def test_canonicalizes_obfuscated_ips_cidr_and_wildcards(self):
        assert str(as_ip("2130706433")) == "127.0.0.1"
        assert str(as_ip("0x7f000001")) == "127.0.0.1"
        assert str(as_ip("017700000001")) == "127.0.0.1"
        assert target_host("https://API.Example.COM:8443/v1") == "api.example.com"

        assert in_scope("https://sub.example.com/login", ["*.example.com"])
        assert in_scope("10.10.5.42", ["10.10.0.0/16"])
        assert not in_scope("10.10.5.42", ["10.10.0.0/16"], blocked=["10.10.5.42"])
        assert not in_scope("http://0x7f000001/admin", ["example.com"])

    def test_hosts_in_command_skips_filenames_and_code_calls(self):
        cmd = "python3 exploit.py --out report.json && curl https://api.example.com/v1 && nmap 10.10.10.5"
        hosts = hosts_in_command(cmd)
        assert "api.example.com" in hosts
        assert "10.10.10.5" in hosts
        assert "exploit.py" not in hosts
        assert "report.json" not in hosts

        py_code = "import json\njson.loads('{}')\nrequests.get('http://2130706433/secret')"
        py_hosts = hosts_in_command(py_code)
        assert "127.0.0.1" in py_hosts
        assert "json.loads" not in py_hosts

    def test_destructive_command_detection(self):
        assert is_destructive_command("rm -rf /")
        assert is_destructive_command("sudo rm -rf /etc")
        assert is_destructive_command("mkfs.ext4 /dev/sda1")
        assert is_destructive_command("dd if=/dev/zero of=/dev/nvme0n1")
        assert is_destructive_command(":(){ :|:& };:")
        assert not is_destructive_command("rm -rf /tmp/bughunter_scratch")
        assert not is_destructive_command("nmap -sV 10.10.10.5")

    async def test_kali_sandbox_blocks_destructive_and_bare_out_of_scope_ip(self):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = _DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["example.com"]
        agent.session_state.task_constraints.strict_mode = True

        res_destructive = await builtin_tools.execute_kali_sandbox(
            agent, {"command": "rm -rf / --no-preserve-root"}
        )
        assert "constraint_violation" in res_destructive
        assert agent.session_state.constraint_violation_events

        res_bare_ip = await builtin_tools.execute_kali_sandbox(
            agent, {"command": "nmap -sV 8.8.8.8"}
        )
        assert "constraint_violation" in res_bare_ip

    def test_swarm_scope_guard_uses_canonical_matching_and_destructive_check(self):
        guard = ScopeGuard(allowed_targets=["10.20.0.0/16", "*.corp.local"], excluded_targets=["10.20.99.1"])
        assert guard.is_in_scope("http://10.20.1.5:8080/api")
        assert guard.is_in_scope("app.corp.local")
        assert not guard.is_in_scope("10.20.99.1")
        assert guard.is_destructive("wipefs -a /dev/sda")


class TestNoiseGovernor:
    async def test_backoff_and_aimd_recovery(self):
        gov = NoiseGovernor(profile="quiet", pace_loopback=True)
        assert gov.base_delay == 3.0
        gov.backoff("https://target.example/api")
        assert gov.stats()["target.example"]["delay"] == 6.0

        # 3 consecutive successes decay the backed-off delay toward base_delay
        gov.record_success("target.example")
        gov.record_success("target.example")
        gov.record_success("target.example")
        assert gov.stats()["target.example"]["delay"] < 6.0

    async def test_off_profile_and_loopback_skip_wait(self):
        gov_off = NoiseGovernor(profile="off")
        assert await gov_off.acquire("https://example.com") == 0.0

        gov_bal = NoiseGovernor(profile="balanced", pace_loopback=False)
        for _ in range(10):
            assert await gov_bal.acquire("http://127.0.0.1:8080") == 0.0


class TestStructuredParsersCoverageAndSast:
    def test_nmap_nuclei_ffuf_gobuster_and_msf_parsers(self):
        nmap_xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="93.184.216.34" addrtype="ipv4"/>
            <hostnames><hostname name="example.com" type="user"/></hostnames>
            <ports>
              <port protocol="tcp" portid="443">
                <state state="open"/>
                <service name="https" product="nginx" version="1.24"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        hosts = parse_nmap_xml_structured(nmap_xml)
        assert len(hosts) == 1
        assert hosts[0]["ip"] == "93.184.216.34"
        assert hosts[0]["ports"][0]["port"] == 443
        assert hosts[0]["ports"][0]["version"] == "nginx 1.24"

        nuclei_jsonl = json.dumps({
            "template-id": "CVE-2024-1234",
            "matched-at": "https://example.com/login",
            "info": {
                "name": "Example Auth Bypass",
                "severity": "critical",
                "description": "Bypass detected",
                "classification": {"cwe-id": ["cwe-287"], "cve-id": ["CVE-2024-1234"], "cvss-score": 9.8},
            },
        })
        findings = parse_nuclei_jsonl(nuclei_jsonl, target="https://example.com")
        assert len(findings) == 1
        assert findings[0]["severity"] == "Critical"
        assert findings[0]["cvss"] == 9.8
        assert findings[0]["cwe"] == "CWE-287"

        ffuf_out = json.dumps({"results": [{"url": "https://example.com/admin", "status": 200, "length": 1024}]})
        assert parse_ffuf_json(ffuf_out) == [{"url": "https://example.com/admin", "status": 200, "length": 1024}]
        assert parse_gobuster_text("/backup (Status: 301) [Size: 178]") == [
            {"path": "/backup", "status": 301, "length": 178}
        ]

        assert valid_msf_module("exploit/unix/webapp/wp_admin_shell_upload")
        assert not valid_msf_module("exploit/../etc/passwd")
        assert "msfconsole -q -x" in build_msf_search("struts")
        assert "set RHOSTS 10.0.0.1" in build_msf_run("auxiliary/scanner/http/http_version", {"RHOSTS": "10.0.0.1"})
        assert parse_msf_search("0  exploit/multi/http/struts2_ognl  2020-01-01") == [
            "exploit/multi/http/struts2_ognl"
        ]
        assert resolve_cvss(None, "High") == 8.0

    def test_session_coverage_and_prompt_injection(self):
        agent = _DummyAgent()
        agent.session_state.record_host_surface(
            "api.example.com",
            ip="93.184.216.10",
            ports=[{"port": 443, "protocol": "tcp", "service": "https", "version": "nginx"}],
            source="nmap",
        )
        agent.session_state.record_host_surface("admin.example.com", ip="93.184.216.11", source="subfinder")
        agent.session_state.record_coverage("nuclei_scan", "https://api.example.com/health")

        cov = agent.session_state.get_coverage_summary()
        assert cov["total_hosts"] == 2
        assert cov["tested_hosts"] == 1
        assert cov["coverage_pct"] == 50.0

        agent.push_steer("Focus on admin.example.com auth flow")
        ctx = build_round_context(agent, round_num=1, max_rounds=10)
        assert "Attack surface coverage: 1/2 hosts tested (50.0%)" in ctx
        assert "Untested hosts: admin.example.com" in ctx
        assert "[Operator steer] Focus on admin.example.com auth flow" in ctx
        # Steering queue drains once consumed
        assert agent.runtime.drain_steer() == []

    async def test_msf_run_scope_and_code_audit_sast(self, tmp_path):
        import bughunter.agent.builtin_tools as builtin_tools

        agent = _DummyAgent()
        agent.session_state.task_constraints.allowed_hosts = ["example.com"]
        agent.session_state.task_constraints.strict_mode = True

        bad_mod = await builtin_tools.execute_msf_run(agent, {"module": "../../etc/passwd"})
        assert "constraint_violation" in bad_mod

        bad_host = await builtin_tools.execute_msf_run(
            agent,
            {"module": "auxiliary/scanner/http/http_version", "options": {"RHOSTS": "evil.com"}},
        )
        assert "constraint_violation" in bad_host

        sample = tmp_path / "vuln_app.py"
        sample.write_text(
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\nAPI_KEY = 'AKIA1234567890ABCDEF'\n",
            encoding="utf-8",
        )
        sast_out = await builtin_tools.execute_code_audit(
            agent, {"path": str(tmp_path), "use_semgrep": False}
        )
        assert "vuln_app.py:" in sast_out
        assert len(agent.session_state.findings) >= 2
        assert any(f.location.endswith(":2") or f.location.endswith(":3") for f in agent.session_state.findings)


class TestPricingAndSarifJsonReports:
    def test_pricing_and_usage_recording(self):
        assert estimate_cost("ollama/llama3", 10000, 5000, provider="ollama") == 0.0
        assert estimate_cost("nvidia/nemotron-3-ultra:free", 10000, 5000) == 0.0
        paid = estimate_cost("moonshotai/kimi-k3.1-pro", 1_000_000, 1_000_000, provider="nvidia")
        assert paid == pytest.approx(3.1)

        agent = _DummyAgent()
        resp = SimpleNamespace(
            model="moonshotai/kimi-k3.1-pro",
            usage=SimpleNamespace(prompt_tokens=1000, completion_tokens=500, total_tokens=1500),
        )
        recorded = record_llm_usage(agent, resp)
        assert recorded["total_tokens"] == 1500
        assert agent.runtime.total_tokens == 1500
        assert agent.session_state.token_usage["total_tokens"] == 1500
        assert agent.session_state.token_usage["estimated_cost_usd"] > 0

    def test_sarif_json_and_humanize_prose(self, tmp_path):
        raw = "This is — an AI report “with quotes”… and trailing  spaces."
        assert humanize_prose(raw) == 'This is, an AI report "with quotes"... and trailing spaces.'

        session = SessionState(target="https://example.com")
        f1 = VulnerabilityFinding(
            title="SQL Injection in login",
            severity="Critical",
            cvss=9.8,
            cwe="CWE-89",
            location="src/auth.py:42",
            vuln_type="SQLi",
            evidence="src/auth.py:42 -> cursor.execute(f'SELECT {u}')",
            remediation="Use parameterized queries.",
        )
        f1.mark_verified("Confirmed SQLi")
        f_rejected = VulnerabilityFinding(title="False Positive", severity="Low")
        f_rejected.mark_rejected("Not reproducible")
        session.add_finding(f1)
        session.add_finding(f_rejected)

        sarif_doc = build_sarif(session.findings, target=session.target or "", version="1.0.0")
        assert sarif_doc["version"] == "2.1.0"
        results = sarif_doc["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "CWE-89"
        assert results[0]["level"] == "error"
        assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/auth.py"
        assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 42

        sarif_path = generate_report(session, str(tmp_path / "out.sarif.json"), report_format="sarif")
        parsed_sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert parsed_sarif["runs"][0]["tool"]["driver"]["name"] == "BugHunter"

        json_path = generate_report(session, str(tmp_path / "out.json"), report_format="json")
        parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
        assert parsed_json["summary"]["verified_count"] == 1
        assert parsed_json["findings"][0]["cwe"] == "CWE-89"


class TestTriageMergeAndWebEndpoints:
    def test_triage_merge_and_web_api(self, tmp_path, monkeypatch):
        from fastapi.testclient import TestClient

        import bughunter.config.settings as settings_mod
        import bughunter.target_state.store as store_mod
        import bughunter.web.services.report_service as report_svc
        import bughunter.web.services.target_service as target_svc
        from bughunter.web.app import create_app

        targets_dir = tmp_path / "targets"
        sessions_dir = tmp_path / "sessions"
        targets_dir.mkdir(parents=True, exist_ok=True)
        sessions_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(settings_mod, "TARGETS_DIR", targets_dir)
        monkeypatch.setattr(settings_mod, "SESSIONS_DIR", sessions_dir)
        monkeypatch.setattr(store_mod, "TARGETS_DIR", targets_dir)
        monkeypatch.setattr(target_svc, "TARGETS_DIR", targets_dir)
        monkeypatch.setattr(report_svc, "SESSIONS_DIR", sessions_dir)
        monkeypatch.setattr(settings_mod, "ensure_dirs", lambda: None)
        monkeypatch.setattr(store_mod, "ensure_dirs", lambda: None)
        monkeypatch.setattr(target_svc, "ensure_dirs", lambda: None)
        monkeypatch.setattr(report_svc, "ensure_dirs", lambda: None)

        session = SessionState(target="https://triage.example")
        session.record_host_surface("triage.example", ip="1.2.3.4", source="nmap")
        session.record_coverage("nmap_scan", "https://triage.example")
        f1 = VulnerabilityFinding(
            title="XSS in search",
            severity="Medium",
            vuln_type="XSS",
            location="https://triage.example/search",
            evidence="Reflected script tag",
            finding_id="f_xss_1",
        )
        f2 = VulnerabilityFinding(
            title="Reflected XSS on /search?q=",
            severity="High",
            cvss=7.2,
            cwe="CWE-79",
            vuln_type="XSS-dup",
            location="https://triage.example/search?q=1",
            evidence="Alert triggered on query param q",
            finding_id="f_xss_2",
        )
        session.findings = [f1, f2]
        save_target_state("https://triage.example", session, command="scan")

        # Unit-level triage & merge check
        triaged = triage_target_finding("https://triage.example", "f_xss_1", "verified", note="Confirmed")
        assert triaged is not None and triaged["verified"] is True

        # Downgrading to rejected must persist cleanly without being reverted by merge_existing
        rejected = triage_target_finding("https://triage.example", "f_xss_1", "rejected", note="False positive")
        assert rejected is not None and rejected["verification_status"] == "rejected"

        merged = merge_target_findings("https://triage.example", "f_xss_1", ["f_xss_2"])
        assert merged is not None and merged["cvss"] == 7.2 and merged["cwe"] == "CWE-79"

        app = create_app()
        client = TestClient(app)

        cov_resp = client.get("/api/targets/https://triage.example/coverage")
        assert cov_resp.status_code == 200
        assert cov_resp.json()["tested_hosts"] == 1

        triage_resp = client.post(
            "/api/targets/https://triage.example/findings/triage",
            json={"finding_id": "f_xss_1", "status": "verified", "note": "Verified in UI"},
        )
        assert triage_resp.status_code == 200
        assert triage_resp.json()["finding"]["verified"] is True

        sarif_resp = client.post(
            "/api/reports/target",
            json={"target": "https://triage.example", "report_format": "sarif"},
        )
        assert sarif_resp.status_code == 200
        sarif_path = sarif_resp.json()["path"]
        assert sarif_path.endswith(".sarif.json")

        dl_resp = client.get(f"/api/reports/download?path={sarif_path}")
        assert dl_resp.status_code == 200
        assert "application/sarif+json" in dl_resp.headers["content-type"]

        # Steer endpoint returns 404 when no running task agent exists
        steer_resp = client.post("/api/tasks/nonexistent/steer", json={"message": "check /admin"})
        assert steer_resp.status_code == 404
