"""Validator Agent - Independent vulnerability verification."""

from __future__ import annotations

import logging
from typing import Any

from pen_agents.agents.base import specialist_agent_node
from pen_agents.core.constants import AgentRole
from pen_agents.prompts.prompts_book import VALIDATOR_SYSTEM_PROMPT
from pen_agents.tools.evidence_tools import save_evidence, submit_finding
from pen_agents.tools.python_executor import execute_python_poc
from pen_agents.tools.shell import execute_command

logger = logging.getLogger(__name__)

VALIDATOR_TOOLS = [execute_command, execute_python_poc, submit_finding, save_evidence]


def _build_validator_task(state: dict[str, Any]) -> str:
    pending_task = state.get("pending_task", {})
    task_desc = pending_task.get("task", "Validate the reported vulnerability")
    target_url = state.get("current_target", {}).get("url", "unknown")

    findings_context = ""
    findings = state.get("findings", [])
    if findings:
        recent_findings = findings[-5:]
        lines = [
            f"- #{f.get('id')} [{f.get('severity')}] {f.get('type')}: {f.get('title')}"
            for f in recent_findings
        ]
        findings_context = f"\n\n[FINDINGS TO VALIDATE]\n" + "\n".join(lines)

    return f"[VALIDATION TASK]\nTarget: {target_url}\nTask: {task_desc}{findings_context}"


async def validator_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Validator agent node for LangGraph."""
    return await specialist_agent_node(
        state,
        role=AgentRole.VALIDATOR,
        system_prompt=VALIDATOR_SYSTEM_PROMPT,
        tools=VALIDATOR_TOOLS,
        task_builder=_build_validator_task,
        action_label="validator",
    )
