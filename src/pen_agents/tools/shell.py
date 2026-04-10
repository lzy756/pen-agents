"""Shell command execution tool for LangGraph agents."""

from __future__ import annotations

import logging
from typing import Annotated

from langchain_core.tools import tool

from pen_agents.core.context import scope_manager_var
from pen_agents.scope.validator import validate_command_safety

logger = logging.getLogger(__name__)


@tool
async def execute_command(
    command: Annotated[str, "The shell command to execute in the Kali Docker container"],
    timeout: Annotated[int, "Execution timeout in seconds (default 120, max 600)"] = 120,
) -> str:
    """Execute a shell command inside the Kali Linux Docker container.

    Available tools include: nmap, nikto, nuclei, sqlmap, dirb, gobuster,
    whatweb, wafw00f, httpx, subfinder, commix, hydra, and more.

    The command runs in an isolated Docker environment with /workspace mounted.
    """
    from pen_agents.core.constants import MAX_COMMAND_TIMEOUT
    from pen_agents.executor.factory import get_executor

    timeout = min(timeout, MAX_COMMAND_TIMEOUT)

    # Safety validation
    is_safe, reason = validate_command_safety(command)
    if not is_safe:
        return f"[BLOCKED] {reason}"

    # Scope validation
    scope_manager = scope_manager_var.get()
    if scope_manager is not None:
        is_valid, reason = scope_manager.validate_command(command)
        if not is_valid:
            return f"[SCOPE VIOLATION] {reason}"

    # Execute
    try:
        executor = await get_executor()
        result = await executor.execute(command, timeout=timeout)
        output = result.truncated_output()
        # Append exit_code marker for failure detection
        return f"{output}\nexit_code: {result.exit_code}"
    except Exception as e:
        logger.error("Command execution failed: %s", e)
        return f"[ERROR] Command execution failed: {e}"
