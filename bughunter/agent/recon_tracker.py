"""Recon dimension tracking helpers for AgentCore."""

from __future__ import annotations

from typing import Any

RECON_MIN_ROUNDS = 8  # ReconnaissancePhasemostLowroundnumber,Lowin this number [DONE] ignored

# ★ Include BOTH tool-result signatures AND natural-language descriptions from notes/confirmed_facts
RECON_DIM_KEYWORDS: dict[str, list[str]] = {
    "server": [
        "open port",
        "open ports",
        "/tcp",
        "/udp",
        "nmap",
        "port scan",
        "port scanning",
        "ServeVersion",
        "service version",
        "realityip",
        "real ip",
        "cdn",
        "Origin site",
        "Operationsystem",
        "osDetection",
        "os detection",
        "middleware",
        "mysql",
        "redis",
        "ipaddress",
        "ipdetection",
        "surviveHost",
        "apache",
        "nginx",
        "tomcat",
        "iis",
        "jetty",
        "ubuntu",
        "centos",
    ],
    "website": [
        "waf",
        "web application firewall",
        "webapplication firewall",
        "sensitive directory",
        "directory scan",
        "dir_enum",
        "dirsearch",
        "gobuster",
        "feroxbuster",
        "Source code leaked",
        ".git",
        ".svn",
        ".ds_store",
        ".env",
        "Backup files",
        ".bak",
        "sameip",
        "cpart",
        "Same network segment",
        "web fingerprint",
        "webFingerprint",
        "technology stack",
        "tech stack",
        "cms",
        "wordpress",
        "dedecms",
        "phpcms",
        "discuz",
        "js_recon",
        "api endpoint",
        "apiendpoint",
        "http://",
        "https://",
        "server:",
        "x-powered-by:",
    ],
    "domain": [
        "whois",
        "Registrant",
        "Registrar",
        "icp",
        "subdomain",
        "subdomain_enum",
        "dns record",
        "dnsRecord",
        "cname",
        "mx record",
        "mxRecord",
        "txt record",
        "txtRecord",
        "certificate transparency",
        "crt.sh",
        "CertificateInfo",
        "sslCertificate",
        "ssl certificate",
        "icpFiling",
    ],
    "personnel": [
        "github_id",
        "followers",
        "following",
        "public_repos",
        "unclecheng",
        "twitter",
        "social eng",
        "social engineering",
        "personnelInfo",
        "Authortrack",
        "person image",
    ],
}


def update_recon_dimension_completion(agent: Any, response: str) -> None:
    """Auto-detect which recon dimensions have been explored.

    Uses signal-weighted sources instead of blindly scanning all round text.
    response Parameters are retained for compatibility with existing callsSignature, but logically do not useOriginalReasoningtext.
    """
    note_text = " ".join(agent.context.state.notes[-15:]).lower()
    fact_text = " ".join(getattr(agent.context.state, "confirmed_facts", [])[-15:]).lower()
    step_text = " ".join(agent.context.state.executed_steps[-15:]).lower()

    for dim, keywords in RECON_DIM_KEYWORDS.items():
        if dim == "personnel":
            if not agent.context.state.recon_dimension4_active:
                continue
            source_text = fact_text
        else:
            source_text = f"{fact_text} {note_text} {step_text}"

        if not source_text.strip():
            continue

        if not agent.context.state.recon_dimensions_completed.get(dim, False):
            if any(kw.lower() in source_text for kw in keywords):
                agent.context.state.mark_recon_dimension(dim)
