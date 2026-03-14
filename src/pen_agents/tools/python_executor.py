"""Python PoC execution tool for LangGraph agents."""

from __future__ import annotations

import logging
from typing import Annotated

from langchain_core.tools import tool

from pen_agents.scope.validator import validate_python_code
from pen_agents.utils.common import log_agent_action

logger = logging.getLogger(__name__)


@tool
async def execute_python_poc(
    code: Annotated[str, "Python source code to execute in the sandbox"],
    timeout: Annotated[int, "Execution timeout in seconds (default 120)"] = 120,
) -> str:
    """Execute Python code in a sandboxed environment.

    The sandbox has access to common libraries: requests, urllib3, socket,
    subprocess, base64, json, re, hashlib, struct, etc.

    Use this for:
    - Custom HTTP requests with session management
    - Complex payload generation
    - Multi-step exploitation logic
    - Data processing and analysis
    """
    from pen_agents.core.constants import MAX_COMMAND_TIMEOUT
    from pen_agents.executor.factory import get_executor

    timeout = min(timeout, MAX_COMMAND_TIMEOUT)

    # Code safety validation
    is_valid, reason = validate_python_code(code)
    if not is_valid:
        return f"[BLOCKED] {reason}"

    # Execute
    try:
        executor = await get_executor()
        result = await executor.execute_python(code, timeout=timeout)
        return result.truncated_output()
    except Exception as e:
        logger.error("Python execution failed: %s", e)
        return f"[ERROR] Python execution failed: {e}"
