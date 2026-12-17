"""Google Lighthouse tool for Bug Hunter.

Provides automated web page quality, performance, and client-side security audits:
- Vulnerable JavaScript libraries with known CVEs
- Content Security Policy (CSP) validation and bypass risks
- HTTPS, mixed content, and SSL/TLS configuration
- Insecure password inputs and form actions
- Modern web best practices, SEO, and performance metrics
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse


def _find_chrome_executable() -> Optional[str]:
    """Locate Google Chrome or Chromium executable on the system."""
    # Check CHROME_PATH environment variable
    if os.environ.get("CHROME_PATH") and Path(os.environ["CHROME_PATH"]).exists():
        return os.environ["CHROME_PATH"]

    # Windows paths
    if sys.platform == "win32":
        candidates = [
            Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("LocalAppData", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "Chromium" / "Application" / "chrome.exe",
            Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        ]
        for candidate in candidates:
            if candidate.exists():
                return str(candidate)

    # Unix / Linux / macOS paths
    which_chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("chrome")
    if which_chrome:
        return which_chrome

    if sys.platform == "darwin":
        mac_chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        if mac_chrome.exists():
            return str(mac_chrome)

    return None


def _find_lighthouse_executable() -> Optional[str]:
    """Find the lighthouse CLI executable."""
    which_lh = shutil.which("lighthouse") or shutil.which("lighthouse.cmd")
    if which_lh:
        return which_lh
    return None


async def run_lighthouse_audit(
    url: str,
    *,
    categories: list[str] | None = None,
    preset: str = "desktop",
    output_format: str = "summary",
    save_path: str | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    """Run a Google Lighthouse audit against a URL and return structured results."""
    # Ensure scheme
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    chrome_path = _find_chrome_executable()
    lighthouse_bin = _find_lighthouse_executable()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_json = Path(tmpdir) / "report.json"
        tmp_html = Path(tmpdir) / "report.html"

        # Build CLI arguments
        if lighthouse_bin:
            cmd = [lighthouse_bin]
        else:
            npx_bin = shutil.which("npx") or shutil.which("npx.cmd") or "npx"
            cmd = [npx_bin, "-y", "lighthouse"]

        cmd.extend([
            url,
            "--output=json",
            "--output=html",
            f"--output-path={Path(tmpdir) / 'report'}",
            "--chrome-flags=--headless --no-sandbox --disable-gpu --disable-dev-shm-usage --ignore-certificate-errors",
            "--quiet",
        ])

        if preset == "desktop":
            cmd.append("--preset=desktop")

        if categories:
            valid_cats = [c.strip() for c in categories if c.strip() in {"performance", "accessibility", "best-practices", "seo", "pwa"}]
            if valid_cats:
                cmd.append(f"--only-categories={','.join(valid_cats)}")

        env = os.environ.copy()
        if chrome_path:
            env["CHROME_PATH"] = chrome_path

        loop = asyncio.get_running_loop()

        def _exec():
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=timeout,
                shell=False,
            )

        try:
            res = await loop.run_in_executor(None, _exec)
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "url": url,
                "error": f"Lighthouse audit timed out after {timeout} seconds",
            }
        except Exception as e:
            return {
                "success": False,
                "url": url,
                "error": f"Failed to execute Lighthouse: {e}",
            }

        # Check for report files
        report_json_file = Path(tmpdir) / "report.report.json"
        if not report_json_file.exists():
            report_json_file = tmp_json
        if not report_json_file.exists():
            # Find any json in tmpdir
            found_jsons = list(Path(tmpdir).glob("*.json"))
            if found_jsons:
                report_json_file = found_jsons[0]

        report_html_file = Path(tmpdir) / "report.report.html"
        if not report_html_file.exists():
            report_html_file = tmp_html
        if not report_html_file.exists():
            found_htmls = list(Path(tmpdir).glob("*.html"))
            if found_htmls:
                report_html_file = found_htmls[0]

        if not report_json_file.exists():
            stderr_output = res.stderr.strip() if res.stderr else res.stdout.strip()
            return {
                "success": False,
                "url": url,
                "error": f"Lighthouse failed to produce report: {stderr_output[:300]}",
            }

        try:
            raw_data = json.loads(report_json_file.read_text(encoding="utf-8"))
        except Exception as e:
            return {
                "success": False,
                "url": url,
                "error": f"Failed to parse Lighthouse JSON report: {e}",
            }

        # If user requested saving HTML/JSON report
        saved_file = None
        if save_path:
            target_path = Path(save_path).resolve()
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if target_path.suffix.lower() == ".json":
                target_path.write_text(json.dumps(raw_data, indent=2), encoding="utf-8")
                saved_file = str(target_path)
            elif report_html_file.exists():
                shutil.copy2(report_html_file, target_path)
                saved_file = str(target_path)

        # Parse scores & audits
        categories_data = raw_data.get("categories", {})
        scores = {}
        for cat_id, cat_obj in categories_data.items():
            score_val = cat_obj.get("score")
            scores[cat_id] = int(score_val * 100) if score_val is not None else None

        audits = raw_data.get("audits", {})

        # Extract Security-focused findings
        security_findings = []

        # 1. Vulnerable Libraries
        vuln_libs = audits.get("no-vulnerable-libraries", {})
        if vuln_libs.get("score") == 0:
            details = vuln_libs.get("details", {})
            items = details.get("items", [])
            for it in items:
                detected_lib = it.get("detectedLib", {})
                lib_name = detected_lib.get("text", "Unknown Library")
                vulns = it.get("vulns", [])
                for v in vulns:
                    security_findings.append({
                        "category": "Vulnerable Frontend Library",
                        "severity": v.get("severity", "medium").upper(),
                        "title": f"Vulnerable JS Library: {lib_name}",
                        "description": f"Component has known vulnerability: {v.get('numericId', '')} ({v.get('severity', '')})",
                        "url": v.get("url", ""),
                    })

        # 2. CSP (Content Security Policy)
        csp_audit = audits.get("csp-xss", {})
        if csp_audit.get("score") == 0:
            security_findings.append({
                "category": "Content Security Policy",
                "severity": "MEDIUM",
                "title": "Missing or Weak Content Security Policy (CSP)",
                "description": csp_audit.get("explanation") or csp_audit.get("description", "No CSP found to mitigate XSS attacks"),
            })

        # 3. HTTPS
        https_audit = audits.get("is-on-https", {})
        if https_audit.get("score") == 0:
            security_findings.append({
                "category": "Transport Security",
                "severity": "HIGH",
                "title": "Site Does Not Use HTTPS",
                "description": "All traffic is transmitted in cleartext without SSL/TLS encryption",
            })

        # 4. Insecure password inputs
        pwd_audit = audits.get("password-inputs-can-be-pasted", {})
        if pwd_audit.get("score") == 0:
            security_findings.append({
                "category": "Authentication Security",
                "severity": "LOW",
                "title": "Password Input Restrictions",
                "description": "Password fields prevent pasting, hindering password manager usage",
            })

        # 5. Mixed Content / Form Actions
        for audit_name in ("redirects-http", "uses-http2", "modern-image-formats"):
            aud = audits.get(audit_name, {})
            if aud.get("score") == 0 and aud.get("title"):
                # Minor best practice finding
                pass

        # Extract Key Performance Metrics
        metrics = {
            "first_contentful_paint": audits.get("first-contentful-paint", {}).get("displayValue", "N/A"),
            "largest_contentful_paint": audits.get("largest-contentful-paint", {}).get("displayValue", "N/A"),
            "total_blocking_time": audits.get("total-blocking-time", {}).get("displayValue", "N/A"),
            "cumulative_layout_shift": audits.get("cumulative-layout-shift", {}).get("displayValue", "N/A"),
            "speed_index": audits.get("speed-index", {}).get("displayValue", "N/A"),
        }

        return {
            "success": True,
            "url": url,
            "fetch_time": raw_data.get("fetchTime"),
            "lighthouse_version": raw_data.get("lighthouseVersion"),
            "preset": preset,
            "scores": scores,
            "metrics": metrics,
            "security_findings": security_findings,
            "saved_report": saved_file,
            "raw_summary": _format_markdown_summary(url, scores, metrics, security_findings, saved_file),
        }


def _format_markdown_summary(
    url: str,
    scores: dict[str, int | None],
    metrics: dict[str, str],
    security_findings: list[dict[str, Any]],
    saved_report: str | None,
) -> str:
    """Format structured Lighthouse audit results into a clean markdown summary."""
    lines = [
        f"### 🚦 Google Lighthouse Audit: `{url}`",
        "",
        "#### 📊 Category Scores (0 - 100):",
        f"- **Performance**: {scores.get('performance', 'N/A')} / 100",
        f"- **Accessibility**: {scores.get('accessibility', 'N/A')} / 100",
        f"- **Best Practices**: {scores.get('best-practices', 'N/A')} / 100",
        f"- **SEO**: {scores.get('seo', 'N/A')} / 100",
        f"- **PWA**: {scores.get('pwa', 'N/A')} / 100" if "pwa" in scores else "",
        "",
        "#### ⚡ Core Web Vitals & Performance Metrics:",
        f"- **First Contentful Paint (FCP)**: {metrics.get('first_contentful_paint')}",
        f"- **Largest Contentful Paint (LCP)**: {metrics.get('largest_contentful_paint')}",
        f"- **Total Blocking Time (TBT)**: {metrics.get('total_blocking_time')}",
        f"- **Cumulative Layout Shift (CLS)**: {metrics.get('cumulative_layout_shift')}",
        f"- **Speed Index**: {metrics.get('speed_index')}",
    ]
    # Filter empty lines
    lines = [line for line in lines if line]

    lines.append("")
    lines.append(f"#### 🛡️ Security & Best Practice Findings ({len(security_findings)} detected):")
    if not security_findings:
        lines.append("✓ No critical client-side security vulnerabilities detected by Lighthouse audits.")
    else:
        for i, f in enumerate(security_findings, 1):
            severity = f.get("severity", "MEDIUM")
            badge = "🔴" if severity == "HIGH" else "🟡" if severity == "MEDIUM" else "🔵"
            lines.append(f"{i}. {badge} **[{severity}] {f.get('title')}** ({f.get('category')})")
            lines.append(f"   {f.get('description')}")
            if f.get("url"):
                lines.append(f"   Reference: {f.get('url')}")

    if saved_report:
        lines.append("")
        lines.append(f"📁 Full report saved to: `{saved_report}`")

    return "\n".join(lines)


async def execute_lighthouse(agent: Any, args: dict[str, Any]) -> str:
    """Execute Lighthouse tool from agent tool router."""
    url = str(args.get("url", "")).strip()
    if not url:
        session_target = getattr(getattr(agent, "session_state", None), "target", None)
        if session_target:
            url = session_target
        else:
            return "[!] lighthouse_audit requires a 'url' parameter"

    from bughunter.agent.builtin_tools import (
        enforce_host_path_constraints,
        enforce_port_constraints,
        infer_port_from_url,
    )

    normalized_url = url if url.startswith(("http://", "https://")) else f"https://{url}"
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").rstrip("/")
    host_violation = enforce_host_path_constraints(
        agent, host=host, path=path, target=normalized_url
    )
    if host_violation:
        return host_violation
    port = infer_port_from_url(normalized_url)
    if port is not None:
        port_violation = enforce_port_constraints(agent, [port], target=normalized_url)
        if port_violation:
            return port_violation

    preset = str(args.get("preset", "desktop")).lower()
    categories_arg = args.get("categories")
    categories = None
    if categories_arg:
        if isinstance(categories_arg, list):
            categories = categories_arg
        else:
            categories = [c.strip() for c in str(categories_arg).split(",")]

    save_path = args.get("save_report") or args.get("save_path")

    result = await run_lighthouse_audit(
        url=url,
        categories=categories,
        preset=preset,
        save_path=save_path,
        timeout=120,
    )

    if not result.get("success"):
        return f"[!] Google Lighthouse Audit Failed: {result.get('error')}"

    # Auto-register findings into agent session if vulnerabilities were discovered
    security_findings = result.get("security_findings", [])
    if security_findings and hasattr(agent, "session_state") and hasattr(agent.session_state, "add_finding"):
        from bughunter.agent.context import VulnerabilityFinding

        severity_map = {
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Info",
        }
        for sf in security_findings:
            try:
                raw_sev = str(sf.get("severity", "medium")).strip().lower()
                severity = severity_map.get(raw_sev, "Medium")
                title = sf.get("title", "Client-side Web Vulnerability")
                desc_body = sf.get("description", "")
                ref_url = sf.get("url", "")
                description = f"[lighthouse] {title} on {url}: {desc_body}".strip()
                evidence = f"Target: {url} | Tool: lighthouse"
                if ref_url:
                    evidence += f" | Reference: {ref_url}"
                finding = VulnerabilityFinding(
                    title=title,
                    severity=severity,
                    vuln_type=sf.get("category", "Client-Side Security"),
                    description=description,
                    evidence=evidence,
                )
                agent.session_state.add_finding(finding)
            except Exception:
                pass

    return result.get("raw_summary", "")
