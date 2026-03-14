"""Evidence collection and finding management tools."""

from __future__ import annotations

import logging
import time
from typing import Annotated, Any

from langchain_core.tools import tool

logger = logging.getLogger(__name__)

# In-memory finding storage (persisted via state)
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
