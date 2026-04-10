"""Evidence collection and finding management tools."""

from __future__ import annotations

import logging
import time
from typing import Annotated, Any

from langchain_core.tools import tool

from pen_agents.core.context import engagement_id_var, evidence_store_var

logger = logging.getLogger(__name__)

# In-memory finding storage (for fast session-level queries)
_findings: list[dict[str, Any]] = []
_evidence: list[dict[str, Any]] = []


@tool
def submit_finding(
    title: Annotated[str, "Short title for the vulnerability finding"],
    vulnerability_type: Annotated[str, "Type of vulnerability (e.g., SQLi, XSS, RCE)"],
    severity: Annotated[str, "Severity level: INFO, LOW, MEDIUM, HIGH, CRITICAL"],
    description: Annotated[str, "Detailed description of the vulnerability"],
    affected_url: Annotated[str, "The URL or endpoint affected"],
    evidence: Annotated[str, "Evidence proving the vulnerability (tool output, response, etc.)"],
    reproduction_steps: Annotated[str, "Step-by-step reproduction instructions"] = "",
    remediation: Annotated[str, "Suggested fix or remediation"] = "",
) -> str:
    """Submit a confirmed vulnerability finding.

    Call this after successfully exploiting or verifying a vulnerability.
    The finding will be included in the final penetration test report.
    """
    finding = {
        "id": len(_findings) + 1,
        "title": title,
        "type": vulnerability_type,
        "severity": severity.upper(),
        "description": description,
        "affected_url": affected_url,
        "evidence": evidence[:2000],
        "reproduction_steps": reproduction_steps,
        "remediation": remediation,
        "timestamp": time.time(),
        "status": "confirmed",
    }

    _findings.append(finding)

    # Persist to SQLite
    store = evidence_store_var.get()
    eid = engagement_id_var.get()
    if store and eid:
        try:
            db_id = store.save_finding(eid, finding)
            finding["db_id"] = db_id
        except Exception as e:
            logger.warning("Failed to persist finding to SQLite: %s", e)

    logger.info(
        "Finding #%d submitted: [%s] %s - %s",
        finding["id"],
        severity,
        vulnerability_type,
        title,
    )
    return (
        f"[FINDING SUBMITTED] #{finding['id']}: [{severity}] {title}\n"
        f"Type: {vulnerability_type}\n"
        f"Affected: {affected_url}"
    )


@tool
def save_evidence(
    description: Annotated[str, "Description of the evidence"],
    content: Annotated[str, "The evidence content (tool output, screenshot path, etc.)"],
    related_finding_id: Annotated[int, "ID of the related finding (0 if none)"] = 0,
) -> str:
    """Save evidence for documentation purposes.

    Use this to preserve important tool outputs, screenshots, or other
    evidence that supports vulnerability findings.
    """
    entry = {
        "id": len(_evidence) + 1,
        "description": description,
        "content": content[:5000],
        "related_finding_id": related_finding_id,
        "timestamp": time.time(),
    }
    _evidence.append(entry)

    # Persist to SQLite
    store = evidence_store_var.get()
    eid = engagement_id_var.get()
    if store and eid:
        try:
            store.save_evidence(eid, {
                "finding_id": related_finding_id if related_finding_id > 0 else None,
                "description": description,
                "content": content[:5000],
            })
        except Exception as e:
            logger.warning("Failed to persist evidence to SQLite: %s", e)

    return f"[EVIDENCE SAVED] #{entry['id']}: {description}"


@tool
def query_findings(
    severity_filter: Annotated[str, "Filter by severity (ALL, CRITICAL, HIGH, MEDIUM, LOW, INFO)"] = "ALL",
) -> str:
    """Query all submitted findings, optionally filtered by severity.

    Returns a summary of all confirmed vulnerability findings.
    """
    if not _findings:
        return "[NO FINDINGS] No vulnerability findings have been submitted yet."

    filtered = _findings
    if severity_filter.upper() != "ALL":
        filtered = [f for f in _findings if f["severity"] == severity_filter.upper()]

    if not filtered:
        return f"[NO FINDINGS] No findings with severity '{severity_filter}'."

    lines = [f"## Findings Summary ({len(filtered)} total)"]
    for f in filtered:
        lines.append(
            f"- #{f['id']} [{f['severity']}] {f['type']}: {f['title']} ({f['affected_url']})"
        )
    return "\n".join(lines)


@tool
def submit_recon_results(
    technologies: Annotated[str, "Comma-separated list of detected technologies"],
    open_ports: Annotated[str, "Comma-separated list of open ports (e.g., '80/http,443/https,22/ssh')"],
    directories: Annotated[str, "Comma-separated list of discovered directories/paths"],
    attack_surface: Annotated[str, "Summary of the identified attack surface"],
    raw_data: Annotated[str, "Raw tool output for reference"] = "",
) -> str:
    """Submit structured reconnaissance results.

    Call this after completing all recon tasks to record findings
    in a structured format for the scanner agent.
    """
    import json

    result = {
        "technologies": [t.strip() for t in technologies.split(",") if t.strip()],
        "open_ports": [p.strip() for p in open_ports.split(",") if p.strip()],
        "directories": [d.strip() for d in directories.split(",") if d.strip()],
        "attack_surface": attack_surface,
        "raw_data": raw_data[:3000],
    }
    return f"[RECON_RESULTS_SUBMITTED]{json.dumps(result)}"


@tool
def submit_scan_results(
    vulnerabilities: Annotated[str, "JSON array of vulnerability candidates, each with type/location/confidence/evidence"],
    summary: Annotated[str, "Overall scan summary"],
) -> str:
    """Submit structured vulnerability scan results.

    Call this after completing scanning to record vulnerability candidates
    for the exploit agent.
    """
    import json

    try:
        vuln_data = json.loads(vulnerabilities) if vulnerabilities.startswith("[") else [{"description": vulnerabilities}]
    except json.JSONDecodeError:
        vuln_data = [{"description": vulnerabilities}]

    result = {
        "vulnerabilities": vuln_data,
        "summary": summary,
    }
    return f"[SCAN_RESULTS_SUBMITTED]{json.dumps(result)}"


def get_all_findings() -> list[dict[str, Any]]:
    """Get all findings (for report generation)."""
    return list(_findings)


def get_all_evidence() -> list[dict[str, Any]]:
    """Get all evidence (for report generation)."""
    return list(_evidence)


def reset_findings() -> None:
    """Reset findings and evidence (for new engagement)."""
    _findings.clear()
    _evidence.clear()
