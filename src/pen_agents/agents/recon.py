"""Recon Agent - Information gathering specialist."""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import AgentRole
from pen_agents.model import get_llm_for_agent
from pen_agents.prompts.prompts_book import RECON_SYSTEM_PROMPT
from pen_agents.tools.python_executor import execute_python_poc
from pen_agents.tools.scope_tools import check_scope
from pen_agents.tools.shell import execute_command
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)

# Tools available to Recon Agent
RECON_TOOLS = [execute_command, execute_python_poc, check_scope]


async def recon_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Recon agent node for LangGraph.

    Performs information gathering with bound tools.
    """
    llm = get_llm_for_agent(AgentRole.RECON)
    llm_with_tools = llm.bind_tools(RECON_TOOLS)
    limiter = get_llm_limiter()

    # Build task context
    pending_task = state.get("pending_task", {})
    task_desc = pending_task.get("task", "Perform initial reconnaissance on the target")

    target = state.get("current_target", {})
    target_url = target.get("url", "unknown")

    system_msg = SystemMessage(content=RECON_SYSTEM_PROMPT)
    task_msg = HumanMessage(
        content=f"[RECON TASK]\nTarget: {target_url}\nTask: {task_desc}"
    )

    messages = [system_msg] + list(state.get("messages", [])[-10:]) + [task_msg]

    await limiter.acquire()
    try:
        response = await llm_with_tools.ainvoke(messages)
    except Exception as e:
        logger.error("Recon agent LLM call failed: %s", e)
        return {
            "messages": [AIMessage(content=f"[RECON ERROR] {e}")],
            "action_history": [f"recon: error - {e}"],
        }

    return {
        "messages": [response],
        "pending_task": None,
        "action_history": [f"recon: executed task for {target_url}"],
        "audit_log": [log_agent_action("recon", "reconnaissance", target_url)],
    }
