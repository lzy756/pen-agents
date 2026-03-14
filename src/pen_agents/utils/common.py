"""Logging utilities for PenAgents framework."""

from __future__ import annotations

import logging
import sys
from pathlib import Path


def setup_logging(
    level: int = logging.INFO,
    log_file: str | None = None,
    engagement_id: str | None = None,
) -> logging.Logger:
    """Set up logging for the framework.

    Creates both console and optional file handlers.
    """
    root_logger = logging.getLogger("pen_agents")
    root_logger.setLevel(level)

    # Console handler with color support via rich
    if not root_logger.handlers:
        console = logging.StreamHandler(sys.stdout)
        console.setLevel(level)
        fmt = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
        console.setFormatter(fmt)
        root_logger.addHandler(console)

    # File handler
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(str(log_path), encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fmt = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )
        fh.setFormatter(fmt)
        root_logger.addHandler(fh)

    return root_logger


def log_agent_action(
    agent_role: str,
    action: str,
    target: str = "",
    details: str = "",
) -> dict:
    """Create a structured audit log entry for an agent action.

    Returns a dict suitable for appending to audit_log in state.
    """
    import time

    entry = {
        "timestamp": time.time(),
        "agent": agent_role,
        "action": action,
        "target": target,
        "details": details[:500] if details else "",
    }

    logger = logging.getLogger(f"pen_agents.{agent_role}")
    logger.info("[%s] %s %s", action, target, details[:100] if details else "")

    return entry
