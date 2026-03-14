"""Jinja2-based report generator."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

logger = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).parent / "templates"


class ReportGenerator:
    """Generates penetration test reports from findings and evidence."""

    def __init__(self, templates_dir: Path | None = None):
        self.templates_dir = templates_dir or TEMPLATES_DIR
        self.env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            autoescape=False,
        )

    def generate(
        self,
        template_name: str,
        engagement_id: str,
        findings: list[dict[str, Any]],
        evidence: list[dict[str, Any]] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """Generate a report from a template."""
        template = self.env.get_template(template_name)

        # Sort findings by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(
            findings,
            key=lambda f: severity_order.get(f.get("severity", "INFO"), 5),
        )

        # Count by severity
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in findings:
            sev = f.get("severity", "INFO")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        context = {
            "engagement_id": engagement_id,
            "date": time.strftime("%Y-%m-%d"),
            "findings": sorted_findings,
            "evidence": evidence or [],
            "severity_counts": severity_counts,
            "total_findings": len(findings),
            "metadata": metadata or {},
        }

        return template.render(**context)

    def save_report(
        self,
        content: str,
        engagement_id: str,
        output_dir: str = "./evidence",
    ) -> Path:
        """Save report content to a file."""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        filename = f"report_{engagement_id}_{time.strftime('%Y%m%d_%H%M%S')}.md"
        report_file = output_path / filename
        report_file.write_text(content, encoding="utf-8")
        logger.info("Report saved: %s", report_file)
        return report_file
