"""SQLite-based evidence store for persistent storage."""

from __future__ import annotations

import logging
import sqlite3
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class EvidenceStore:
    """Persistent evidence storage using SQLite."""

    def __init__(self, db_path: str = "./evidence/evidence.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        """Initialize the database schema."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    vulnerability_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    affected_url TEXT,
                    evidence TEXT,
                    reproduction_steps TEXT,
                    remediation TEXT,
                    cvss_score REAL,
                    status TEXT DEFAULT 'confirmed',
                    created_at REAL NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    finding_id INTEGER,
                    description TEXT NOT NULL,
                    content TEXT,
                    category TEXT DEFAULT 'general',
                    created_at REAL NOT NULL,
                    FOREIGN KEY (finding_id) REFERENCES findings(id)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT,
                    details TEXT,
                    created_at REAL NOT NULL
                )
            """)
            conn.commit()

    def save_finding(self, engagement_id: str, finding: dict[str, Any]) -> int:
        """Save a vulnerability finding to the database."""
        with sqlite3.connect(str(self.db_path)) as conn:
            cursor = conn.execute(
                """INSERT INTO findings
                   (engagement_id, title, vulnerability_type, severity, description,
                    affected_url, evidence, reproduction_steps, remediation, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    engagement_id,
                    finding.get("title", ""),
                    finding.get("type", ""),
                    finding.get("severity", "INFO"),
                    finding.get("description", ""),
                    finding.get("affected_url", ""),
                    finding.get("evidence", ""),
                    finding.get("reproduction_steps", ""),
                    finding.get("remediation", ""),
                    finding.get("status", "confirmed"),
                    time.time(),
                ),
            )
            conn.commit()
            return cursor.lastrowid or 0

    def save_evidence(self, engagement_id: str, evidence: dict[str, Any]) -> int:
        """Save evidence to the database."""
        with sqlite3.connect(str(self.db_path)) as conn:
            cursor = conn.execute(
                """INSERT INTO evidence
                   (engagement_id, finding_id, description, content, category, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    engagement_id,
                    evidence.get("finding_id"),
                    evidence.get("description", ""),
                    evidence.get("content", ""),
                    evidence.get("category", "general"),
                    time.time(),
                ),
            )
            conn.commit()
            return cursor.lastrowid or 0

    def save_audit_entry(self, engagement_id: str, entry: dict[str, Any]) -> None:
        """Save an audit log entry."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                """INSERT INTO audit_log
                   (engagement_id, agent, action, target, details, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    engagement_id,
                    entry.get("agent", ""),
                    entry.get("action", ""),
                    entry.get("target", ""),
                    entry.get("details", ""),
                    time.time(),
                ),
            )
            conn.commit()

    def get_findings(self, engagement_id: str) -> list[dict[str, Any]]:
        """Get all findings for an engagement."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ? ORDER BY severity",
                (engagement_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_audit_log(self, engagement_id: str) -> list[dict[str, Any]]:
        """Get audit log for an engagement."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
            return [dict(row) for row in rows]
