"""SARIF 2.1.0 report builder for CI/CD and GitHub Code Scanning integration.

Adapted and improved from REDCELL's SARIF exporter with:
- Automatic file:line region extraction for SAST findings
- CVSS 3.1 security-severity fallback via resolve_cvss()
- Clean CWE / CVE rule metadata
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from bughunter.agent.tool_parsers import resolve_cvss

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_FILE_LINE_RE = re.compile(r"^(.+?):(\d+)$")


def _extract_location(finding: Any, fallback_target: str = "") -> tuple[str, int | None]:
    """Extract (uri, start_line) from a finding's location/evidence."""
    raw = str(getattr(finding, "location", "") or "").strip()
    if not raw:
        for text in (getattr(finding, "evidence", ""), getattr(finding, "description", "")):
            if not text:
                continue
            url_m = re.search(r"https?://[^\s<>'\")\]]+", str(text))
            if url_m:
                raw = url_m.group(0)
                break
            fl_m = re.search(r"([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+):(\d+)", str(text))
            if fl_m:
                raw = f"{fl_m.group(1)}:{fl_m.group(2)}"
                break
    if not raw:
        raw = fallback_target or "unspecified"

    m = _FILE_LINE_RE.match(raw)
    if m and not raw.startswith(("http://", "https://")):
        return m.group(1).replace("\\", "/"), int(m.group(2))
    return raw, None


def build_sarif(
    findings: Iterable[Any],
    *,
    target: str = "",
    version: str = "1.0.0",
) -> dict[str, Any]:
    """Convert BugHunter findings into a SARIF 2.1.0 document."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if getattr(f, "verification_status", "") == "rejected":
            continue
        title = str(getattr(f, "title", "") or "Security Finding")
        sev = str(getattr(f, "severity", "Medium") or "Medium")
        sev_lower = sev.strip().lower()
        level = _SARIF_LEVEL.get(sev_lower, "warning")
        cvss = resolve_cvss(getattr(f, "cvss", None), sev)
        cwe = str(getattr(f, "cwe", "") or "")
        cve = str(getattr(f, "cve", "") or "")
        vuln_type = str(getattr(f, "vuln_type", "") or "")
        finding_id = str(getattr(f, "finding_id", "") or title)

        rule_id = cwe or cve or vuln_type or title
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": (cwe or vuln_type or title)[:120],
                "shortDescription": {"text": title[:200]},
                "helpUri": "https://github.com/Unclecheng-li/BugHunter",
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": str(cvss),
                    "cwe": cwe,
                    "cve": cve,
                },
            }

        uri, start_line = _extract_location(f, fallback_target=target)
        phys_loc: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if start_line is not None and start_line > 0:
            phys_loc["region"] = {"startLine": start_line}

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} ({sev}, CVSS {cvss})"},
                "locations": [{"physicalLocation": phys_loc}],
                "properties": {
                    "severity": sev,
                    "cvss": cvss,
                    "status": str(getattr(f, "verification_status", "pending")),
                    "lifecycle_status": str(getattr(f, "lifecycle_status", "candidate")),
                    "cwe": cwe,
                    "cve": cve,
                    "findingId": finding_id,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BugHunter",
                        "version": version,
                        "informationUri": "https://github.com/Unclecheng-li/BugHunter",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
