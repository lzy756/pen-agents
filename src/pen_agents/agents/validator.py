"""Validator Agent - Independent vulnerability verification."""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import AgentRole
from pen_agents.model import get_llm_for_agent
from pen_agents.prompts.prompts_book import VALIDATOR_SYSTEM_PROMPT
from pen_agents.tools.evidence_tools import save_evidence, submit_finding
from pen_agents.tools.python_executor import execute_python_poc
from pen_agents.tools.shell import execute_command
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)

VALIDATOR_TOOLS = [execute_command, execute_python_poc, submit_finding, save_evidence]


async def validator_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Validator agent node for LangGraph.

    Independently verifies vulnerability findings.
    """
    llm = get_llm_for_agent(AgentRole.VALIDATOR)
    llm_with_tools = llm.bind_tools(VALIDATOR_TOOLS)
    limiter = get_llm_limiter()

    pending_task = state.get("pending_task", {})
    task_desc = pending_task.get("task", "Validate the reported vulnerability")

    target = state.get("current_target", {})
    target_url = target.get("url", "unknown")

    # Include existing findings for validation context
    findings_context = ""
    findings = state.get("findings", [])
    if findings:
        recent_findings = findings[-5:]
        findings_lines = []
        for f in recent_findings:
            findings_lines.append(
                f"- #{f.get('id')} [{f.get('severity')}] {f.get('type')}: {f.get('title')}"
            )
        findings_context = f"\n\n[FINDINGS TO VALIDATE]\n" + "\n".join(findings_lines)

    system_msg = SystemMessage(content=VALIDATOR_SYSTEM_PROMPT)
    task_msg = HumanMessage(
        content=f"[VALIDATION TASK]\nTarget: {target_url}\nTask: {task_desc}{findings_context}"
    )

    messages = [system_msg] + list(state.get("messages", [])[-10:]) + [task_msg]

    await limiter.acquire()
    try:
        response = await llm_with_tools.ainvoke(messages)
    except Exception as e:
        logger.error("Validator agent LLM call failed: %s", e)
        return {
            "messages": [AIMessage(content=f"[VALIDATOR ERROR] {e}")],
            "action_history": [f"validator: error - {e}"],
        }

    return {
        "messages": [response],
        "pending_task": None,
        "action_history": [f"validator: validated findings for {target_url}"],
        "audit_log": [log_agent_action("validator", "validate", target_url)],
    }
