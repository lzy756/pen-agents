"""Recon Agent - Information gathering specialist."""

from __future__ import annotations

import json
import logging
from typing import Any

from langchain_core.messages import AIMessage, ToolMessage

from pen_agents.agents.base import specialist_agent_node
from pen_agents.core.constants import AgentRole
from pen_agents.prompts.prompts_book import RECON_SYSTEM_PROMPT
from pen_agents.tools.evidence_tools import submit_recon_results
from pen_agents.tools.python_executor import execute_python_poc
from pen_agents.tools.scope_tools import check_scope
from pen_agents.tools.shell import execute_command

logger = logging.getLogger(__name__)

# Tools available to Recon Agent
RECON_TOOLS = [execute_command, execute_python_poc, check_scope, submit_recon_results]


def _build_recon_task(state: dict[str, Any]) -> str:
    pending_task = state.get("pending_task", {})
    task_desc = pending_task.get("task", "Perform initial reconnaissance on the target")
    target_url = state.get("current_target", {}).get("url", "unknown")
    return f"[RECON TASK]\nTarget: {target_url}\nTask: {task_desc}"


def _recon_post_process(state: dict[str, Any], response: AIMessage) -> dict[str, Any]:
    """Extract structured recon results from tool messages if available."""
    for msg in reversed(state.get("messages", [])):
        if isinstance(msg, ToolMessage):
            content = msg.content if isinstance(msg.content, str) else str(msg.content)
            if "[RECON_RESULTS_SUBMITTED]" in content:
                try:
                    json_str = content.split("[RECON_RESULTS_SUBMITTED]", 1)[1]
                    return {"recon_results": json.loads(json_str)}
                except (json.JSONDecodeError, IndexError):
                    pass
                break
        elif isinstance(msg, AIMessage):
            break
    return {}


async def recon_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Recon agent node for LangGraph."""
    return await specialist_agent_node(
        state,
        role=AgentRole.RECON,
        system_prompt=RECON_SYSTEM_PROMPT,
        tools=RECON_TOOLS,
        task_builder=_build_recon_task,
        post_process=_recon_post_process,
        action_label="recon",
    )
