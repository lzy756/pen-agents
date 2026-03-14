"""Failure detection and auto-recovery logic."""

from __future__ import annotations

import logging
import re
from typing import Any

from pen_agents.core.constants import CONSECUTIVE_FAILURE_THRESHOLD

logger = logging.getLogger(__name__)

# Patterns indicating tool execution failure
FAILURE_PATTERNS = [
    r"error|exception|traceback|failed|timeout|refused|denied",
    r"connection\s+reset|no\s+route\s+to\s+host",
    r"404\s+not\s+found|403\s+forbidden|500\s+internal",
    r"command\s+not\s+found|permission\s+denied",
]

# Patterns indicating success
SUCCESS_PATTERNS = [
    r"200\s+ok|success|completed|found|vulnerable|exploited",
    r"password|credentials|token|flag|admin",
    r"root|shell|access\s+granted|privilege",
]


def detect_failure(tool_output: str) -> bool:
    """Detect if a tool output indicates failure.

    Uses heuristic pattern matching.
    """
    output_lower = tool_output.lower()

    # Check for success patterns first (may contain "error" in context)
    for pattern in SUCCESS_PATTERNS:
        if re.search(pattern, output_lower):
            return False

    # Check for failure patterns
    for pattern in FAILURE_PATTERNS:
        if re.search(pattern, output_lower):
            return True

    # Empty output is also considered failure
    if not tool_output.strip():
        return True

    return False


def should_request_advisor(state: dict[str, Any]) -> bool:
    """Check if the current failure count warrants advisor intervention.

    Triggers at multiples of CONSECUTIVE_FAILURE_THRESHOLD (3, 6, 9...).
    """
    failures = state.get("consecutive_failures", 0)
    last_advisor = state.get("last_advisor_at_failures", 0)

    if failures <= 0:
        return False

    if failures >= CONSECUTIVE_FAILURE_THRESHOLD and failures > last_advisor:
        if failures % CONSECUTIVE_FAILURE_THRESHOLD == 0:
            return True

    return False


def update_failure_count(
    state: dict[str, Any],
    is_failure: bool,
) -> dict[str, Any]:
    """Update failure counters in state.

    Resets on success, increments on failure.
    Returns partial state update dict.
    """
    if is_failure:
        new_count = state.get("consecutive_failures", 0) + 1
        logger.warning("Consecutive failure #%d", new_count)
        updates: dict[str, Any] = {"consecutive_failures": new_count}

        if should_request_advisor({"consecutive_failures": new_count, **state}):
            updates["request_advisor_help"] = True
            logger.info("Requesting advisor help after %d failures", new_count)

        return updates
    else:
        return {
            "consecutive_failures": 0,
            "request_advisor_help": False,
        }
