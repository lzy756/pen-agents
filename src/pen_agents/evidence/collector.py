"""Evidence collector for gathering and organizing test evidence."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class EvidenceCollector:
    """Collects and organizes evidence during penetration testing."""

    def __init__(self, evidence_dir: str = "./evidence"):
        self.evidence_dir = Path(evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self._items: list[dict[str, Any]] = []

    def add(
        self,
        description: str,
        content: str,
        category: str = "general",
        finding_id: int | None = None,
    ) -> int:
        """Add an evidence item."""
        item = {
            "id": len(self._items) + 1,
            "description": description,
            "content": content,
            "category": category,
            "finding_id": finding_id,
            "timestamp": time.time(),
        }
        self._items.append(item)
        logger.info("Evidence #%d collected: %s", item["id"], description)
        return item["id"]

    def save_file(self, filename: str, content: str | bytes) -> Path:
        """Save evidence content to a file."""
        path = self.evidence_dir / filename
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        logger.info("Evidence file saved: %s", path)
        return path

    def get_by_finding(self, finding_id: int) -> list[dict[str, Any]]:
        """Get all evidence for a specific finding."""
        return [e for e in self._items if e.get("finding_id") == finding_id]

    def get_all(self) -> list[dict[str, Any]]:
        """Get all collected evidence."""
        return list(self._items)

    def summary(self) -> str:
        """Get a text summary of all evidence."""
        if not self._items:
            return "No evidence collected."
        lines = [f"Evidence Summary ({len(self._items)} items):"]
        for item in self._items:
            lines.append(
                f"  #{item['id']} [{item['category']}] {item['description']}"
            )
        return "\n".join(lines)
