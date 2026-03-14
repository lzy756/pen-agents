"""Shell command execution tool for LangGraph agents."""

from __future__ import annotations

import logging
from typing import Annotated

from langchain_core.tools import tool

from pen_agents.scope.manager import ScopeManager
from pen_agents.scope.validator import validate_command_safety
from pen_agents.utils.common import log_agent_action

logger = logging.getLogger(__name__)

# Module-level scope manager reference (set during graph initialization)
_scope_manager: ScopeManager | None = None


def set_scope_manager(manager: ScopeManager) -> None:
    """Set the scope manager for command validation."""
    global _scope_manager
    _scope_manager = manager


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
    if _scope_manager is not None:
        is_valid, reason = _scope_manager.validate_command(command)
        if not is_valid:
            return f"[SCOPE VIOLATION] {reason}"

    # Execute
    try:
        executor = await get_executor()
        result = await executor.execute(command, timeout=timeout)
        return result.truncated_output()
    except Exception as e:
        logger.error("Command execution failed: %s", e)
        return f"[ERROR] Command execution failed: {e}"
