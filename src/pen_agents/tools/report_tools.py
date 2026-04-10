"""Report generation tools using Jinja2 templates."""

from __future__ import annotations

import logging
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

    Uses Jinja2 templates for professional formatting.

    Available report types:
    - executive_summary: High-level summary for management
    - technical_report: Detailed technical findings
    - full: Complete report with both sections
    """
    from pen_agents.reporting.generator import ReportGenerator
    from pen_agents.tools.evidence_tools import get_all_evidence, get_all_findings

    findings = get_all_findings()
    evidence = get_all_evidence()

    if not findings:
        return "[NO DATA] No findings to generate report from. Submit findings first."

    generator = ReportGenerator()
    metadata = {"client": client_name, "target": engagement_id}

    template_map = {
        "executive_summary": "executive_summary.md.j2",
        "technical_report": "technical_report.md.j2",
    }

    try:
        if report_type == "full":
            exec_content = generator.generate(
                "executive_summary.md.j2", engagement_id, findings, evidence, metadata,
            )
            tech_content = generator.generate(
                "technical_report.md.j2", engagement_id, findings, evidence, metadata,
            )
            content = exec_content + "\n\n---\n\n" + tech_content
        else:
            template = template_map.get(report_type, "technical_report.md.j2")
            content = generator.generate(
                template, engagement_id, findings, evidence, metadata,
            )

        report_path = generator.save_report(content, engagement_id)
        logger.info("Report generated: %s", report_path)
        return f"[REPORT GENERATED] Saved to {report_path}\n\n{content[:3000]}"

    except Exception as e:
        logger.error("Report generation failed: %s", e)
        return f"[REPORT ERROR] Failed to generate report: {e}"
