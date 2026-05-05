"""Base specialist agent implementation to reduce code duplication.

All specialist agents (recon, scanner, exploit, validator, reporter) share
the same core workflow: get LLM → bind tools → build messages → invoke → handle errors.
This module extracts that common logic.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import AgentRole
from pen_agents.model import get_llm_for_agent
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)


async def specialist_agent_node(
    state: dict[str, Any],
    *,
    role: AgentRole,
    system_prompt: str,
    tools: list,
    task_builder: Callable[[dict[str, Any]], str],
    post_process: Callable[[dict[str, Any], AIMessage], dict[str, Any]] | None = None,
    recent_messages: int = 10,
    action_label: str = "",
) -> dict[str, Any]:
    """Generic specialist agent node for LangGraph.

    Args:
        state: Current PenTestState.
        role: Agent role enum value.
        system_prompt: System prompt string.
        tools: List of LangChain tools to bind.
        task_builder: Function that builds the HumanMessage content string from state.
        post_process: Optional function that adds extra fields to the result dict.
            Receives (state, response) and returns a dict of additional state updates.
        recent_messages: Number of recent messages to include (default 10).
        action_label: Label for action_history/audit_log (defaults to role name).
    """
    label = action_label or role.value
    llm = get_llm_for_agent(role)
    llm_with_tools = llm.bind_tools(tools)
    limiter = get_llm_limiter()

    # Build messages
    system_msg = SystemMessage(content=system_prompt)
    task_content = task_builder(state)
    task_msg = HumanMessage(content=task_content)
    messages = [system_msg] + list(state.get("messages", [])[-recent_messages:]) + [task_msg]

    # Rate-limited LLM call
    await limiter.acquire()
    try:
        response = await llm_with_tools.ainvoke(messages)
    except Exception as e:
        logger.error("%s agent LLM call failed: %s", label.capitalize(), e)
        return {
            "messages": [AIMessage(content=f"[{label.upper()} ERROR] {e}")],
            "action_history": [f"{label}: error - {e}"],
        }

    target_url = state.get("current_target", {}).get("url", "unknown")
    result: dict[str, Any] = {
        "messages": [response],
        "pending_task": None,
        "active_agent": label if response.tool_calls else None,
        "action_history": [f"{label}: executed task for {target_url}"],
        "audit_log": [log_agent_action(label, label, target_url)],
    }

    # Agent-specific post-processing
    if post_process is not None:
        extra = post_process(state, response)
        if extra:
            result.update(extra)

    return result
