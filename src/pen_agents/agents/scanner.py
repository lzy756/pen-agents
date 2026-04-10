"""Scanner Agent - Vulnerability scanning specialist."""

from __future__ import annotations

import json
import logging
from typing import Any

from langchain_core.messages import AIMessage, ToolMessage

from pen_agents.agents.base import specialist_agent_node
from pen_agents.core.constants import AgentRole
from pen_agents.prompts.prompts_book import SCANNER_SYSTEM_PROMPT
from pen_agents.tools.evidence_tools import submit_scan_results
from pen_agents.tools.python_executor import execute_python_poc
from pen_agents.tools.scope_tools import check_scope
from pen_agents.tools.shell import execute_command

logger = logging.getLogger(__name__)

SCANNER_TOOLS = [execute_command, execute_python_poc, check_scope, submit_scan_results]


def _build_scanner_task(state: dict[str, Any]) -> str:
    pending_task = state.get("pending_task", {})
    task_desc = pending_task.get("task", "Perform vulnerability scanning")
    target_url = state.get("current_target", {}).get("url", "unknown")

    recon_context = ""
    recon_results = state.get("recon_results")
    if recon_results:
        recon_context = f"\n\n[RECON DATA]\n{str(recon_results)[:2000]}"

    return f"[SCAN TASK]\nTarget: {target_url}\nTask: {task_desc}{recon_context}"


def _scanner_post_process(state: dict[str, Any], response: AIMessage) -> dict[str, Any]:
    """Extract structured scan results from tool messages if available."""
    for msg in reversed(state.get("messages", [])):
        if isinstance(msg, ToolMessage):
            content = msg.content if isinstance(msg.content, str) else str(msg.content)
            if "[SCAN_RESULTS_SUBMITTED]" in content:
                try:
                    json_str = content.split("[SCAN_RESULTS_SUBMITTED]", 1)[1]
                    return {"scan_results": json.loads(json_str)}
                except (json.JSONDecodeError, IndexError):
                    pass
                break
        elif isinstance(msg, AIMessage):
            break
    return {}


async def scanner_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Scanner agent node for LangGraph."""
    return await specialist_agent_node(
        state,
        role=AgentRole.SCANNER,
        system_prompt=SCANNER_SYSTEM_PROMPT,
        tools=SCANNER_TOOLS,
        task_builder=_build_scanner_task,
        post_process=_scanner_post_process,
        action_label="scanner",
    )
