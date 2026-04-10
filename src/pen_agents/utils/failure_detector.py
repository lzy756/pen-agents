"""Failure detection and auto-recovery logic."""

from __future__ import annotations

import logging
import re
from typing import Any

from pen_agents.core.constants import CONSECUTIVE_FAILURE_THRESHOLD

logger = logging.getLogger(__name__)

# Patterns indicating definitive tool execution failure (require specific context)
FAILURE_PATTERNS = [
    r"(?:^|\n)\s*traceback\s*\(most recent call",        # Python traceback
    r"connection\s+(?:refused|reset|timed?\s*out)",        # Network failures
    r"no\s+route\s+to\s+host",
    r"command\s+not\s+found",
    r"permission\s+denied",
    r"timeout\s+(?:exceeded|expired|reached)",             # Generic timeout
    r"\[BLOCKED\]",                                         # Our own safety block
    r"\[SCOPE VIOLATION\]",                                 # Our own scope block
    r"\[ERROR\]",                                           # Our own error wrapper
    r"exit[_ ]code:\s*(?:[1-9]\d*)",                       # Non-zero exit code marker
]

# Patterns indicating definitive success
SUCCESS_PATTERNS = [
    r"\[FINDING SUBMITTED\]",                               # Our own finding marker
    r"\[EVIDENCE SAVED\]",                                  # Our own evidence marker
    r"\[RECON_RESULTS_SUBMITTED\]",                         # Structured results
    r"\[SCAN_RESULTS_SUBMITTED\]",                          # Structured results
    r"exit[_ ]code:\s*0\b",                                # Zero exit code marker
]


def detect_failure(tool_output: str) -> bool:
    """Detect if a tool output indicates failure.

    Priority:
    1. Check for structured exit_code markers (most reliable)
    2. Check for our own success/failure markers
    3. Fall back to heuristic patterns
    4. Non-empty output without failure markers is considered success
    """
    if not tool_output.strip():
        return True

    output_lower = tool_output.lower()

    # Check for structured exit code first (most reliable signal)
    exit_code_match = re.search(r"exit[_ ]code:\s*(\d+)", output_lower)
    if exit_code_match:
        return int(exit_code_match.group(1)) != 0

    # Check for our own success markers
    for pattern in SUCCESS_PATTERNS:
        if re.search(pattern, tool_output, re.IGNORECASE):
            return False

    # Check for definitive failure patterns
    for pattern in FAILURE_PATTERNS:
        if re.search(pattern, output_lower):
            return True

    # No clear signal — assume success (tool produced output without errors)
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
