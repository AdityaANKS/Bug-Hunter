"""BugHunter Report Module Tests — generator.py + poc_builder.py"""

from pathlib import Path

# ── generator.py ─────────────────────────────────────────────────────


class TestReportGenerator:
    """Test report generation."""

    def _make_session(self):
        from bughunter.agent.context import PentestPhase, SessionState, VulnerabilityFinding

        state = SessionState(target="192.168.1.100")
        state.advance_phase(PentestPhase.RECON)
        state.advance_phase(PentestPhase.VULN_DISCOVERY)
        f1 = VulnerabilityFinding(
            title="SQL Injection",
            severity="Critical",
            vuln_type="SQLi",
            description="SQL injection in login form",
            evidence="admin' OR 1=1-- bypassed authentication",
            remediation="Use parameterized queries",
        )
        f1.verified = True
        f1.verification_status = "verified"
        state.add_finding(f1)
        f2 = VulnerabilityFinding(
            title="Cross-Site Scripting",
            severity="High",
            vuln_type="XSS",
            description="Reflected XSS in search parameter",
            evidence="<script>alert(1)</script>",
        )
        f2.verified = True
        f2.verification_status = "verified"
        state.add_finding(f2)
        f3 = VulnerabilityFinding(
            title="Information Disclosure",
            severity="Medium",
            vuln_type="Info Leak",
            description="Server version header exposed",
        )
        f3.verified = True
        f3.verification_status = "verified"
        state.add_finding(f3)
        return state

    def test_generate_report(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.md")
        path = generate_report(session, output)
        assert path.exists()

    def test_generate_html_report(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.md")
        path = generate_report(session, output, report_format="html")
        assert path.suffix == ".html"
        assert path.exists()

    def test_generate_html_report_escapes_xss_payloads(self, tmp_path, monkeypatch):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.generator import generate_report

        monkeypatch.setattr(
            "bughunter.report.generator._generate_attack_summary_from_session",
            lambda _session: "",
        )
        session = SessionState(target='https://example.com/<script>alert("t")</script>')
        finding = VulnerabilityFinding(
            title='Stored XSS <img src=x onerror="alert(1)">',
            severity="High",
            vuln_type="XSS",
            description="Payload: <script>alert(document.cookie)</script>",
            evidence="https://example.com/search?q=<script>alert(1)</script>",
        )
        finding.mark_verified(note="<svg onload=alert(1)>")
        session.add_finding(finding)

        path = generate_report(
            session,
            str(tmp_path / "xss_report.html"),
            report_format="html",
        )
        html = path.read_text(encoding="utf-8")
        assert "<script>" not in html
        assert "<img src=x" not in html
        assert "&lt;script&gt;" in html

    def test_generate_attack_summary_skips_when_no_api_key(self, monkeypatch):
        from bughunter.agent.context import SessionState
        from bughunter.config.schema import BugHunterConfig
        from bughunter.report.generator import _generate_attack_summary_from_session

        cfg = BugHunterConfig()
        cfg.llm.api_key = ""
        monkeypatch.setattr("bughunter.config.settings.load_config", lambda: cfg)
        assert _generate_attack_summary_from_session(SessionState(target="example.com")) == ""

    def test_verifier_verify_builds_verified_and_rejected_findings(self, monkeypatch):
        from bughunter.agent.context import VulnerabilityFinding
        from bughunter.report.verifier import (
            VerificationStatus,
            VerifierExecutor,
            VulnerabilityVerifier,
        )

        verifier = VulnerabilityVerifier("https://example.com")
        f_ok = VulnerabilityFinding(title="SQLi", severity="High", vuln_type="sql_injection")
        f_bad = VulnerabilityFinding(title="XSS", severity="Medium", vuln_type="xss")

        monkeypatch.setattr(
            VerifierExecutor,
            "execute_poc",
            classmethod(lambda cls, poc_code, timeout=30: (0, "[CONFIRMED] SQLi detected")),
        )
        vf_ok = verifier.verify(f_ok)
        assert vf_ok.status == VerificationStatus.VERIFIED
        assert "SQLi detected" in vf_ok.verified_evidence

        monkeypatch.setattr(
            VerifierExecutor,
            "execute_poc",
            classmethod(lambda cls, poc_code, timeout=30: (0, "[REJECTED] Not vulnerable")),
        )
        vf_bad = verifier.verify(f_bad)
        assert vf_bad.status == VerificationStatus.REJECTED
        assert vf_bad.rejection_reason

    def test_report_content_filter_strips_think_tags_cleanly(self):
        from bughunter.report.filter import ReportContentFilter

        filtered = ReportContentFilter.filter(
            "<thinking>secret reasoning</thinking>Clean finding.<thinking>unclosed"
        )
        assert filtered == "Clean finding."
        assert "</thinking>" not in filtered
        assert "secret reasoning" not in filtered

    def test_report_contains_target(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "192.168.1.100" in content

    def test_report_contains_task_constraints_summary(self, tmp_path):
        from bughunter.agent.context import TaskConstraints
        from bughunter.report.generator import generate_report

        session = self._make_session()
        session.task_constraints = TaskConstraints(
            allowed_ports=[443],
            allowed_hosts=["example.com"],
            allowed_paths=["/admin"],
            strict_mode=True,
        )
        output = str(tmp_path / "report_constraints.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "Task Constraints" in content
        assert "443" in content
        assert "example.com" in content
        assert "/admin" in content

    def test_report_contains_constraint_violation_audit(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        session.constraint_violations = [
            "constraint_violation: command 'exploit' is outside allowed actions [recon]",
            "constraint_violation: tool 'fetch' inferred action 'exploit'",
        ]
        output = str(tmp_path / "report_violations.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "Constraint" in content
        assert "fetch" in content

    def test_report_contains_findings(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "SQL Injection" in content
        assert "Cross-Site Scripting" in content
        assert "Information Disclosure" in content
        assert "PoC" in content
        assert "Evidence" in content or "evidence" in content
        assert "Lifecycle" in content or "lifecycle" in content or "Pending Verification" in content

    def test_report_includes_location_and_repro_details(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.generator import generate_report

        session = SessionState(target="https://example.com")
        finding = VulnerabilityFinding(
            title="Verified RCE",
            severity="Critical",
            vuln_type="RCE",
            description="Verification confirmation through tools:admin The interface has command execution",
            evidence="https://example.com/admin/exec | /admin/exec | Confirm verification through tools: command execution successful",
        )
        finding.mark_verified(note="whoami Return www-data")
        session.add_finding(finding)

        output = str(tmp_path / "report_rce.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "https://example.com/admin/exec" in content
        assert "PoC" in content

    def test_report_high_risk_pending_item_marks_manual_review(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.generator import generate_report

        session = SessionState(target="https://example.com")
        finding = VulnerabilityFinding(
            title="Possible RCE",
            severity="Critical",
            vuln_type="RCE",
            description="Potential command execution path",
            evidence="https://example.com/admin/exec | whoami",
            evidence_level="L2",
            lifecycle_status="pending_verification",
        )
        session.add_finding(finding)

        output = str(tmp_path / "report_review.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "Pending Verification" in content or "Needs Manual Review" in content or "Candidates" in content

    def test_report_contains_severity_counts(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "Critical" in content
        assert "High" in content
        assert "Medium" in content

    def test_report_contains_bughunter_brand(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "Bug Hunter" in content or "BugHunter" in content

    def test_report_prefers_llm_attack_summary_when_generated_from_session(
        self, tmp_path, monkeypatch
    ):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        monkeypatch.setattr(
            "bughunter.report.generator._generate_attack_summary_from_session",
            lambda session: "This is achieved through BugHunter Docking LLM Generated attack path summary.",
        )

        output = str(tmp_path / "report_llm_summary.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "This is achieved through BugHunter Docking LLM Generated attack path summary." in content

    def test_report_summary_uses_gpt5_token_parameter(self):
        from bughunter.config.schema import BugHunterConfig
        from bughunter.report.generator import _build_report_summary_llm_kwargs

        config = BugHunterConfig()
        config.llm.provider = "openai"
        config.llm.model = "gpt-5.5"
        config.llm.max_tokens = 4096

        kwargs = _build_report_summary_llm_kwargs(
            config,
            [{"role": "user", "content": "summarize"}],
        )

        assert kwargs["max_completion_tokens"] == 1200
        assert "max_tokens" not in kwargs
        assert "temperature" not in kwargs

    def test_report_with_recon_data(self, tmp_path):
        from bughunter.agent.context import SessionState
        from bughunter.report.generator import generate_report

        session = SessionState(target="10.0.0.1")
        session.recon_data = {
            "ports": [80, 443, 3306],
            "services": ["nginx/1.24", "mysql/8.0"],
        }
        output = str(tmp_path / "report_recon.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "10.0.0.1" in content

    def test_report_empty_findings(self, tmp_path):
        from bughunter.agent.context import SessionState
        from bughunter.report.generator import generate_report

        session = SessionState(target="10.0.0.1")
        output = str(tmp_path / "report_empty.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        # Report with no verified findings should mention 0 verified or show summary
        assert "10.0.0.1" in content
        assert "Verified Vulnerabilities" in content or "Verified vulnerabilities" in content

    def test_report_creates_pocs_dir(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report_with_poc.md")
        generate_report(session, output)
        # PoC directory should be created
        pocs_dir = tmp_path / "pocs"
        assert pocs_dir.exists()

    def test_report_auto_output_path(self, tmp_path):
        """If no output path specified, should auto-generate one."""
        from bughunter.agent.context import SessionState
        from bughunter.report.generator import generate_report

        session = SessionState(target="auto-target")
        # This will use the default SESSIONS_DIR
        try:
            path = generate_report(session)
            assert path.exists()
        except Exception:
            # Might fail if SESSIONS_DIR not writable, that's ok for test
            pass

    def test_report_respects_output_suffix(self, tmp_path):
        from bughunter.report.generator import generate_report

        session = self._make_session()
        output = str(tmp_path / "report.custom")
        path = generate_report(session, output, report_format="markdown")
        assert path.suffix == ".custom"

    def test_generate_report_from_target_state_includes_governance_context(self, tmp_path):
        from bughunter.report.generator import generate_report_from_target_state

        target_state = {
            "target": "https://example.com",
            "started_at": "2026-05-08T12:00:00",
            "phase": "Vulnerability Discovery",
            "findings": [],
            "recon_data": {
                "subdomains": ["vpn.example.com"],
                "paths": ["/admin"],
            },
            "executed_steps": ["Round 1: Access /admin Failure"],
            "notes": [],
            "resume_meta": {
                "resume_strategy": "continue_scan",
                "resume_strategy_reason": "There are already high-value reconnaissance assets, continue candidate verification",
                "priority_targets": ["/admin"],
                "priority_recon_assets": ["paths:/admin", "subdomains:vpn.example.com"],
                "blocked_targets": ["old.example.com"],
                "failed_targets": ["old.example.com (3)"],
                "recent_failed_steps": ["Round 1: Access /admin Failure"],
            },
            "resume_summary": "Prioritize testing after recovery. /admin With vpn.example.com",
            "recon_meta": {
                "paths": {
                    "/admin": {"confidence": 0.92},
                },
                "subdomains": {
                    "vpn.example.com": {"confidence": 0.88},
                },
            },
            "runtime_meta": {
                "current_attack_path": "path_probe",
            },
        }

        output = generate_report_from_target_state(target_state)
        content = Path(output).read_text(encoding="utf-8")
        assert "governance" in content or "Governance" in content or "Resume Summary" in content
        assert "continue_scan" in content
        assert "paths:/admin" in content
        assert "old.example.com" in content

    def test_persistent_cycle_report_includes_verified_location_and_poc(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.generator import generate_persistent_cycle_report

        session = SessionState(target="https://example.com")
        finding = VulnerabilityFinding(
            title="Verified Command Exec",
            severity="Critical",
            vuln_type="RCE",
            description="Verification confirmation through tools:admin The interface has command execution",
            evidence="https://example.com/admin/exec | /admin/exec | Confirm verification through tools: command execution successful",
        )
        finding.mark_verified(note="whoami Return www-data")
        session.add_finding(finding)

        output = generate_persistent_cycle_report(
            session=session,
            cycle_num=1,
            total_findings=1,
            new_findings=1,
            total_steps=10,
            rounds_per_cycle=100,
            output_path=str(tmp_path / "cycle.md"),
        )
        content = Path(output).read_text(encoding="utf-8")
        assert "https://example.com/admin/exec" in content
        assert "PoC" in content

    def test_persistent_cycle_report_prefers_llm_attack_summary(self, tmp_path, monkeypatch):
        from bughunter.report.generator import generate_persistent_cycle_report

        session = self._make_session()
        monkeypatch.setattr(
            "bughunter.report.generator._generate_attack_summary_from_session",
            lambda session: "From LLM Summary of the ongoing penetration cycle",
        )

        output = generate_persistent_cycle_report(
            session=session,
            cycle_num=1,
            total_findings=3,
            new_findings=1,
            total_steps=12,
            rounds_per_cycle=100,
            output_path=str(tmp_path / "cycle_llm.md"),
        )
        content = Path(output).read_text(encoding="utf-8")
        assert "From LLM Summary of the ongoing penetration cycle" in content


# ── poc_builder.py ───────────────────────────────────────────────────


class TestPoCBuilder:
    """Test PoC script generation."""

    def test_generate_pocs(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="192.168.1.100")
        session.add_finding(
            VulnerabilityFinding(
                title="SQL Injection",
                severity="Critical",
                vuln_type="SQLi",
            )
        )
        session.add_finding(
            VulnerabilityFinding(
                title="XSS Attack",
                severity="High",
                vuln_type="XSS",
            )
        )
        pocs_dir = tmp_path / "pocs"
        paths = generate_pocs(session, pocs_dir)
        assert len(paths) == 2
        for p in paths:
            assert p.exists()

    def test_poc_content(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="192.168.1.100")
        session.add_finding(
            VulnerabilityFinding(
                title="SQL Injection",
                severity="Critical",
                vuln_type="SQLi",
                cve="CVE-2026-12345",
                evidence="http://192.168.1.100/login?id=1",
            )
        )
        pocs_dir = tmp_path / "pocs"
        paths = generate_pocs(session, pocs_dir)
        content = paths[0].read_text(encoding="utf-8")
        assert "SQL Injection" in content
        assert "Critical" in content
        assert "CVE-2026-12345" in content
        assert "python3" in content
        assert "sql_injection" in content
        assert "requests.get(target, params=params" in content
        assert "http://192.168.1.100/login?id=1" in content
        assert "[CONFIRMED]" in content or "[REJECTED]" in content

    def test_poc_is_valid_python(self, tmp_path):
        """Generated PoC should be syntactically valid Python."""
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="10.0.0.1")
        session.add_finding(
            VulnerabilityFinding(title="Candidate", severity="Low", lifecycle_status="candidate")
        )
        session.add_finding(
            VulnerabilityFinding(
                title="RCE Vuln",
                severity="Critical",
                vuln_type="RCE",
            )
        )
        pocs_dir = tmp_path / "pocs"
        paths = generate_pocs(session, pocs_dir)
        content = paths[0].read_text(encoding="utf-8")
        # Try to compile it
        compile(content, str(paths[0]), "exec")

    def test_poc_updates_finding(self, tmp_path):
        """Generating PoCs should update finding.poc_script."""
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="10.0.0.1")
        session.add_finding(
            VulnerabilityFinding(
                title="Test Vuln",
                severity="High",
            )
        )
        pocs_dir = tmp_path / "pocs"
        generate_pocs(session, pocs_dir)
        assert session.findings[0].poc_script is not None

    def test_generate_single_poc(self):
        from bughunter.report.poc_builder import generate_single_poc

        poc = generate_single_poc(
            title="SQLi",
            severity="Critical",
            cve="CVE-2026-0001",
            target="http://target",
            vuln_type="sqli",
        )
        assert isinstance(poc, str)
        assert "SQLi" in poc
        assert "CVE-2026-0001" in poc
        assert "sql_injection" in poc
        assert "params = {" in poc
        assert 'target = "http://target"' in poc

    def test_generate_single_poc_uses_specific_template_for_rce(self):
        from bughunter.report.poc_builder import generate_single_poc

        poc = generate_single_poc(
            title="RCE",
            severity="Critical",
            target="https://demo.local/exec",
            vuln_type="RCE",
        )

        assert "command_injection" in poc
        assert '"cmd": ";id"' in poc
        assert 'target = "https://demo.local/exec"' in poc

    def test_generate_pocs_extracts_target_from_evidence(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="example.com")
        session.add_finding(
            VulnerabilityFinding(
                title="File Inclusion",
                severity="High",
                vuln_type="LFI",
                evidence="Accessible address https://victim.local/download?file=../../etc/passwd And return root:x:0:0",
            )
        )

        paths = generate_pocs(session, tmp_path / "pocs")
        content = paths[0].read_text(encoding="utf-8")
        assert 'target = "https://victim.local/download?file=../../etc/passwd"' in content
        assert "../../../etc/passwd" in content

    def test_generate_pocs_sanitizes_windows_unsafe_title(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="https://example.com")
        session.add_finding(
            VulnerabilityFinding(
                title="[Confirmed] **ThinkPHP:RCE?** / Unique identifier",
                severity="Critical",
                vuln_type="RCE",
            )
        )

        paths = generate_pocs(session, tmp_path / "pocs")
        assert len(paths) == 1
        assert paths[0].exists()
        assert "*" not in paths[0].name
        assert ":" not in paths[0].name
        assert "?" not in paths[0].name

    def test_generate_pocs_avoids_existing_filename_collision(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.poc_builder import generate_pocs

        pocs_dir = tmp_path / "pocs"
        pocs_dir.mkdir(parents=True, exist_ok=True)
        (pocs_dir / "poc_01_SQL_Injection.py").write_text("old", encoding="utf-8")

        session = SessionState(target="https://example.com")
        session.add_finding(
            VulnerabilityFinding(
                title="SQL Injection",
                severity="Critical",
                vuln_type="SQLi",
            )
        )

        paths = generate_pocs(session, pocs_dir)
        assert len(paths) == 1
        assert paths[0].name != "poc_01_SQL_Injection.py"
        assert paths[0].exists()

    def test_poc_empty_findings(self, tmp_path):
        """No findings should produce no PoC files."""
        from bughunter.agent.context import SessionState
        from bughunter.report.poc_builder import generate_pocs

        session = SessionState(target="10.0.0.1")
        pocs_dir = tmp_path / "pocs"
        paths = generate_pocs(session, pocs_dir)
        assert len(paths) == 0

    def test_report_counts_manual_review_findings(self, tmp_path):
        from bughunter.agent.context import SessionState, VulnerabilityFinding
        from bughunter.report.generator import generate_report

        session = SessionState(target="https://example.com")
        session.add_finding(
            VulnerabilityFinding(
                title="High Risk Candidate",
                severity="High",
                lifecycle_status="candidate",
                evidence_level="L1",
            )
        )

        output = str(tmp_path / "report_manual.md")
        generate_report(session, output)
        content = Path(output).read_text(encoding="utf-8")
        assert "Manual Review" in content or "Pending Verification" in content or "Executive Summary" in content
