"""Structured command builders and output parsers for BugHunter tools.

Pure, unit-testable functions adapted and improved from REDCELL's nmap/webscan/msf
parsers to automatically populate SessionState attack surface, CVSS/CWE findings,
and endpoint discoveries.
"""

from __future__ import annotations

import json
import re
import shlex
import xml.etree.ElementTree as ET
from typing import Any

_CVSS_BY_SEVERITY: dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 3.1,
    "info": 0.0,
}

_SEVERITY_CANONICAL: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "informational": "Info",
}

_MSF_MODULE_RE = re.compile(r"\b((?:exploit|auxiliary|post|payload|encoder|nop|evasion)/[\w/\-.]+)")
_MSF_MODULE_OK = re.compile(r"^[\w/\-.]+$")


def resolve_cvss(raw_cvss: Any = None, severity: str = "Medium") -> float:
    """Resolve CVSS 3.1 score, falling back to severity baseline when absent/zero."""
    try:
        score = float(raw_cvss) if raw_cvss is not None else 0.0
    except (TypeError, ValueError):
        score = 0.0
    if score <= 0.0:
        score = _CVSS_BY_SEVERITY.get(str(severity or "info").strip().lower(), 0.0)
    return round(max(0.0, min(10.0, score)), 1)


def canonical_severity(severity: str | None) -> str:
    """Normalize severity string into Critical/High/Medium/Low/Info."""
    key = str(severity or "info").strip().lower()
    return _SEVERITY_CANONICAL.get(key, "Info")


# ── Nmap XML structured extraction ───────────────────────────────────────


def parse_nmap_xml_structured(xml_output: str) -> list[dict[str, Any]]:
    """Extract structured hosts, hostnames, and open ports/services from nmap -oX XML."""
    hosts: list[dict[str, Any]] = []
    if not xml_output or "<nmaprun" not in xml_output:
        return hosts
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError:
        return hosts

    for host in root.findall(".//host"):
        status = host.find("status")
        if status is not None and status.get("state") == "down":
            continue
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        if not addr:
            first_addr = host.find("address")
            addr = first_addr.get("addr", "") if first_addr is not None else ""

        hostnames = [
            hn.get("name", "")
            for hn in host.findall("./hostnames/hostname")
            if hn.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for p in host.findall("./ports/port"):
            st = p.find("state")
            if st is None or st.get("state") not in ("open", "open|filtered"):
                continue
            svc = p.find("service")
            service = svc.get("name", "") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            ver = " ".join(x for x in (product, version) if x)
            try:
                port_num = int(p.get("portid", 0) or 0)
            except ValueError:
                port_num = 0
            ports.append(
                {
                    "port": port_num,
                    "protocol": p.get("protocol", "tcp"),
                    "service": service,
                    "version": ver,
                }
            )
        if addr or hostnames or ports:
            hosts.append({"ip": addr, "hostnames": hostnames, "ports": ports})
    return hosts


# ── Nuclei JSONL parser ──────────────────────────────────────────────────


def parse_nuclei_jsonl(output: str, target: str = "") -> list[dict[str, Any]]:
    """Parse Nuclei `-jsonl` output into structured candidate finding dicts."""
    findings: list[dict[str, Any]] = []
    for line in (output or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        classification = (
            info.get("classification") if isinstance(info.get("classification"), dict) else {}
        )
        cwe_ids = classification.get("cwe-id") or []
        cve_ids = classification.get("cve-id") or []
        cwe = ""
        if isinstance(cwe_ids, list) and cwe_ids:
            cwe = str(cwe_ids[0]).upper().replace("CWE-CWE-", "CWE-")
        elif isinstance(cwe_ids, str) and cwe_ids:
            cwe = cwe_ids.upper().replace("CWE-CWE-", "CWE-")

        cve = None
        if isinstance(cve_ids, list) and cve_ids:
            cve = str(cve_ids[0]).upper()
        elif isinstance(cve_ids, str) and cve_ids:
            cve = cve_ids.upper()

        sev = canonical_severity(info.get("severity") or "info")
        raw_score = classification.get("cvss-score")
        cvss = resolve_cvss(raw_score, sev)
        matched_at = str(obj.get("matched-at") or obj.get("host") or target or "")
        template_id = str(obj.get("template-id") or "")
        title = str(info.get("name") or template_id or "Nuclei finding")

        findings.append(
            {
                "title": title,
                "severity": sev,
                "cvss": cvss,
                "cwe": cwe or None,
                "cve": cve,
                "location": matched_at,
                "vuln_type": template_id or "nuclei",
                "description": str(info.get("description") or ""),
                "evidence": f"{matched_at} (template: {template_id})" if template_id else matched_at,
                "remediation": str(info.get("remediation") or ""),
            }
        )
    return findings


# ── FFUF & Gobuster parsers ──────────────────────────────────────────────


def parse_ffuf_json(output: str) -> list[dict[str, Any]]:
    """Parse ffuf `-of json` payload from stdout into endpoint dicts."""
    text = (output or "").strip()
    start = text.find("{")
    if start < 0:
        return []
    try:
        doc = json.loads(text[start:])
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []
    out: list[dict[str, Any]] = []
    for r in doc.get("results") or []:
        if not isinstance(r, dict):
            continue
        out.append(
            {
                "url": str(r.get("url", "")),
                "status": int(r.get("status", 0) or 0),
                "length": int(r.get("length", 0) or 0),
            }
        )
    return out


def parse_gobuster_text(output: str) -> list[dict[str, Any]]:
    """Parse gobuster dir lines like `/admin (Status: 301) [Size: 178]`."""
    out: list[dict[str, Any]] = []
    for line in (output or "").splitlines():
        m = re.match(r"\s*(\S+)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?", line)
        if m:
            out.append(
                {
                    "path": m.group(1),
                    "status": int(m.group(2)),
                    "length": int(m.group(3) or 0),
                }
            )
    return out


# ── Metasploit structured helpers ────────────────────────────────────────


def valid_msf_module(module: str) -> bool:
    """Validate Metasploit module path against injection or path traversal."""
    m = (module or "").strip()
    return bool(m) and bool(_MSF_MODULE_OK.match(m)) and ".." not in m


def build_msf_search(query: str) -> str:
    """Build shell-quoted non-interactive msfconsole module search command."""
    return f"msfconsole -q -x {shlex.quote(f'search {query}; exit')}"


def build_msf_run(module: str, options: dict[str, Any] | None = None) -> str:
    """Build shell-quoted non-interactive msfconsole execution script."""
    lines = [f"use {module}"]
    for k, v in (options or {}).items():
        key = re.sub(r"[^A-Za-z0-9_]", "", str(k))
        if not key:
            continue
        val = str(v).replace(";", " ").replace("\n", " ")
        lines.append(f"set {key} {val}")
    lines.extend(["run", "exit"])
    return f"msfconsole -q -x {shlex.quote('; '.join(lines))}"


def parse_msf_search(output: str) -> list[str]:
    """Extract ordered, deduplicated Metasploit module paths from search output."""
    seen: set[str] = set()
    out: list[str] = []
    for line in (output or "").splitlines():
        m = _MSF_MODULE_RE.search(line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            out.append(m.group(1))
    return out
