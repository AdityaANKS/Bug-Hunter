"""plug-inResult → SessionState.findings bridging layer.

Put the plug-inOutputof PluginFinding Convert to Agent used VulnerabilityFinding,
and press finding_id Remove overlap and merge SessionState, enable the pluginResultEnterReport Generationlink.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from bughunter.agent.context import SessionState, VulnerabilityFinding
from bughunter.plugins.result import PluginFinding, PluginResult, RiskLevel

# plug-inRisk level → VulnerabilityCriticaldegree (with VulnerabilityFinding.severity value alignment)
RISK_TO_SEVERITY: dict[RiskLevel, str] = {
    RiskLevel.INFO: "Info",
    RiskLevel.LOW: "Low",
    RiskLevel.MEDIUM: "Medium",
    RiskLevel.HIGH: "High",
    RiskLevel.CRITICAL: "Critical",
}


def _evidence_level_for(confidence: float) -> str:
    """according toConfidenceRoughly map the evidence level (the plug-in does not actively connect to the Internet for verification, and the finalHighGive L2)."""
    if confidence >= 0.8:
        return "L2"
    return "L1"


def plugin_finding_to_vuln_finding(
    finding: PluginFinding,
    *,
    plugin_id: str = "",
) -> VulnerabilityFinding:
    """put the single PluginFinding Convert to VulnerabilityFinding."""
    evidence_obj = finding.evidence or {}
    try:
        evidence_text = (
            json.dumps(evidence_obj, ensure_ascii=False)
            if isinstance(evidence_obj, (dict, list))
            else str(evidence_obj)
        )
    except (TypeError, ValueError):
        evidence_text = str(evidence_obj)

    source = plugin_id or finding.metadata.get("plugin_id", "")
    description = finding.description
    if source:
        prefix = f"[plug-in:{source}] "
        description = f"{prefix}{description}" if description else prefix.strip()

    target = (finding.target or "").strip()
    if target:
        if target not in description:
            description = f"{description} (target: {target})".strip()
        if not evidence_text:
            evidence_text = f"target={target}"
        elif target not in evidence_text:
            evidence_text = f"target={target} | {evidence_text}"

    finding_id = ""
    if target:
        digest = hashlib.sha256(
            f"{finding.vuln_type}|{finding.title}|{target}".encode("utf-8")
        ).hexdigest()[:12]
        prefix_id = (finding.vuln_type or finding.title or "plugin")[:32]
        finding_id = f"{prefix_id}_{digest}"

    return VulnerabilityFinding(
        title=finding.title,
        severity=RISK_TO_SEVERITY.get(finding.risk, "Info"),
        vuln_type=finding.vuln_type,
        description=description,
        evidence=evidence_text[:500],
        remediation=finding.remediation,
        evidence_level=_evidence_level_for(finding.confidence),
        lifecycle_status="pending_verification",
        finding_id=finding_id,
    )


def merge_plugin_results_into_session(
    session: SessionState,
    results: PluginResult | list[PluginResult],
) -> int:
    """Put a batch of plug-insResultMediumof finding merge into session,ReturnAdded (after deduplication) quantity."""
    if isinstance(results, PluginResult):
        results = [results]

    added = 0
    for result in results:
        for finding in result.findings:
            vuln = plugin_finding_to_vuln_finding(finding, plugin_id=result.plugin_id)
            if session.add_finding(vuln):
                added += 1
    return added


def summarize_plugin_results(results: list[PluginResult]) -> dict[str, Any]:
    """Summarize a batch of plug-insResult,for CLI / Report presentation."""
    findings = sum(len(result.findings) for result in results)
    errors = [result for result in results if result.error and not result.skipped]
    skipped = [result for result in results if result.skipped]
    return {
        "plugins": len(results),
        "findings": findings,
        "errors": len(errors),
        "skipped": len(skipped),
    }
