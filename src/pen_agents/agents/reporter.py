"""Reporter Agent - Penetration test report generation."""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage

from pen_agents.agents.base import specialist_agent_node
from pen_agents.core.constants import AgentRole
from pen_agents.prompts.prompts_book import REPORTER_SYSTEM_PROMPT
from pen_agents.tools.evidence_tools import query_findings
from pen_agents.tools.report_tools import generate_report

logger = logging.getLogger(__name__)

REPORTER_TOOLS = [generate_report, query_findings]


def _build_reporter_task(state: dict[str, Any]) -> str:
    engagement_id = state.get("engagement_id", "unknown")
    config = state.get("engagement_config", {})
    client_name = config.get("client", "")
    return (
        f"[REPORT TASK]\n"
        f"Generate the final penetration test report.\n"
        f"Engagement ID: {engagement_id}\n"
        f"Client: {client_name}\n"
        f"First query all findings, then generate the full report."
    )


def _reporter_post_process(state: dict[str, Any], response: AIMessage) -> dict[str, Any]:
    """Only mark finished when no pending tool calls (report fully generated)."""
    if not (isinstance(response, AIMessage) and response.tool_calls):
        return {"is_finished": True}
    return {}


async def reporter_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Reporter agent node for LangGraph."""
    return await specialist_agent_node(
        state,
        role=AgentRole.REPORTER,
        system_prompt=REPORTER_SYSTEM_PROMPT,
        tools=REPORTER_TOOLS,
        task_builder=_build_reporter_task,
        post_process=_reporter_post_process,
        recent_messages=5,
        action_label="reporter",
    )
