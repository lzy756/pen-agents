"""Command and code validators for safety enforcement."""

from __future__ import annotations

import logging
import re

from pen_agents.core.constants import BLOCKED_COMMAND_PATTERNS

logger = logging.getLogger(__name__)


def validate_command_safety(command: str) -> tuple[bool, str]:
    """Check if a command is safe to execute (not destructive).

    Returns (is_safe, reason).
    """
    for pattern in BLOCKED_COMMAND_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            return False, f"Blocked dangerous command pattern: {pattern}"

    return True, "Command passed safety validation"


def validate_python_code(code: str) -> tuple[bool, str]:
    """Validate Python code before execution.

    Checks syntax and dangerous patterns.
    Returns (is_valid, reason).
    """
    # Syntax check via compile
    try:
        compile(code, "<poc>", "exec")
    except SyntaxError as e:
        return False, f"Syntax error: {e}"

    # Check for dangerous imports/operations
    dangerous_patterns = [
        (r"\bos\.system\s*\(\s*['\"]rm\s+-rf", "Destructive os.system call"),
        (r"\bshutil\.rmtree\s*\(\s*['\"/]", "Destructive shutil.rmtree on root paths"),
        (r"\bsubprocess.*\brm\s+-rf\s+/", "Destructive subprocess command"),
    ]

    for pattern, desc in dangerous_patterns:
        if re.search(pattern, code, re.IGNORECASE):
            return False, f"Blocked dangerous code pattern: {desc}"

    return True, "Code passed safety validation"
