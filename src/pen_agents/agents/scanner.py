"""Scanner Agent - Vulnerability scanning specialist."""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import AgentRole
from pen_agents.model import get_llm_for_agent
from pen_agents.prompts.prompts_book import SCANNER_SYSTEM_PROMPT
from pen_agents.tools.python_executor import execute_python_poc
from pen_agents.tools.scope_tools import check_scope
from pen_agents.tools.shell import execute_command
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)

SCANNER_TOOLS = [execute_command, execute_python_poc, check_scope]


async def scanner_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Scanner agent node for LangGraph.

    Performs vulnerability scanning with bound tools.
    """
    llm = get_llm_for_agent(AgentRole.SCANNER)
    llm_with_tools = llm.bind_tools(SCANNER_TOOLS)
    limiter = get_llm_limiter()

    pending_task = state.get("pending_task", {})
    task_desc = pending_task.get("task", "Perform vulnerability scanning")

    target = state.get("current_target", {})
    target_url = target.get("url", "unknown")

    # Include recon results if available
    recon_context = ""
    recon_results = state.get("recon_results")
    if recon_results:
        recon_context = f"\n\n[RECON DATA]\n{str(recon_results)[:2000]}"

    system_msg = SystemMessage(content=SCANNER_SYSTEM_PROMPT)
    task_msg = HumanMessage(
        content=f"[SCAN TASK]\nTarget: {target_url}\nTask: {task_desc}{recon_context}"
    )

    messages = [system_msg] + list(state.get("messages", [])[-10:]) + [task_msg]

    await limiter.acquire()
    try:
        response = await llm_with_tools.ainvoke(messages)
    except Exception as e:
        logger.error("Scanner agent LLM call failed: %s", e)
        return {
            "messages": [AIMessage(content=f"[SCANNER ERROR] {e}")],
            "action_history": [f"scanner: error - {e}"],
        }

    return {
        "messages": [response],
        "pending_task": None,
        "action_history": [f"scanner: scanned {target_url}"],
        "audit_log": [log_agent_action("scanner", "scan", target_url)],
    }
