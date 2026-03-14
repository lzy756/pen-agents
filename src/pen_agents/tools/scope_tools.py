"""Scope checking tools for LangGraph agents."""

from __future__ import annotations

import logging
from typing import Annotated

from langchain_core.tools import tool

logger = logging.getLogger(__name__)


@tool
def check_scope(
    target: Annotated[str, "Target URL, IP address, or hostname to check"],
) -> str:
    """Check if a target is within the authorized penetration testing scope.

    Always call this before performing any active scanning or exploitation
    against a new target. Returns whether the target is in scope.
    """
    from pen_agents.tools.shell import _scope_manager

    if _scope_manager is None:
        return "[WARNING] No scope manager configured. Proceeding without scope check."

    in_scope, reason = _scope_manager.check_target(target)
    if in_scope:
        return f"[IN SCOPE] {reason}"
    else:
        return f"[OUT OF SCOPE] {reason}. DO NOT proceed with this target."
