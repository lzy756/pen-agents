"""Report generation tools."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Annotated

from langchain_core.tools import tool

logger = logging.getLogger(__name__)


@tool
def generate_report(
    report_type: Annotated[str, "Report type: executive_summary, technical_report, or full"],
    engagement_id: Annotated[str, "Engagement identifier"],
    client_name: Annotated[str, "Client name for the report"] = "",
) -> str:
    """Generate a penetration test report from collected findings and evidence.

    Available report types:
    - executive_summary: High-level summary for management
    - technical_report: Detailed technical findings
    - full: Complete report with both sections
    """
    from pen_agents.tools.evidence_tools import get_all_evidence, get_all_findings

    findings = get_all_findings()
    evidence = get_all_evidence()

    if not findings:
        return "[NO DATA] No findings to generate report from. Submit findings first."

    # Count by severity
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "INFO")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    report_lines = [
        f"# Penetration Test Report",
        f"",
        f"**Engagement ID:** {engagement_id}",
        f"**Client:** {client_name or 'N/A'}",
        f"**Date:** {time.strftime('%Y-%m-%d')}",
        f"**Total Findings:** {len(findings)}",
        f"",
        f"## Risk Summary",
        f"",
        f"| Severity | Count |",
        f"|----------|-------|",
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        report_lines.append(f"| {sev} | {severity_counts[sev]} |")

    report_lines.extend(["", "## Findings Detail", ""])

    for f in sorted(findings, key=lambda x: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(x.get("severity", "INFO"))):
        report_lines.extend([
            f"### [{f['severity']}] {f['title']}",
            f"",
            f"**Type:** {f['type']}",
            f"**Affected:** {f['affected_url']}",
            f"",
            f"**Description:**",
            f"{f['description']}",
            f"",
        ])
        if f.get("reproduction_steps"):
            report_lines.extend([
                f"**Reproduction Steps:**",
                f"{f['reproduction_steps']}",
                f"",
            ])
        if f.get("evidence"):
            report_lines.extend([
                f"**Evidence:**",
                f"```",
                f"{f['evidence'][:1000]}",
                f"```",
                f"",
            ])
        if f.get("remediation"):
            report_lines.extend([
                f"**Remediation:**",
                f"{f['remediation']}",
                f"",
            ])
        report_lines.append("---")
        report_lines.append("")

    report_content = "\n".join(report_lines)

    # Save to file
    output_dir = Path("evidence")
    output_dir.mkdir(exist_ok=True)
    report_path = output_dir / f"report_{engagement_id}_{time.strftime('%Y%m%d_%H%M%S')}.md"
    report_path.write_text(report_content, encoding="utf-8")

    logger.info("Report generated: %s", report_path)
    return f"[REPORT GENERATED] Saved to {report_path}\n\n{report_content[:3000]}"
