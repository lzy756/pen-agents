"""Reporter Agent - Penetration test report generation."""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import AgentRole
from pen_agents.model import get_llm_for_agent
from pen_agents.prompts.prompts_book import REPORTER_SYSTEM_PROMPT
from pen_agents.tools.evidence_tools import query_findings
from pen_agents.tools.report_tools import generate_report
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)

REPORTER_TOOLS = [generate_report, query_findings]


async def reporter_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Reporter agent node for LangGraph.

    Generates the penetration test report.
    """
    llm = get_llm_for_agent(AgentRole.REPORTER)
    llm_with_tools = llm.bind_tools(REPORTER_TOOLS)
    limiter = get_llm_limiter()

    engagement_id = state.get("engagement_id", "unknown")
    config = state.get("engagement_config", {})
    client_name = config.get("client", "")

    system_msg = SystemMessage(content=REPORTER_SYSTEM_PROMPT)
    task_msg = HumanMessage(
        content=(
            f"[REPORT TASK]\n"
            f"Generate the final penetration test report.\n"
            f"Engagement ID: {engagement_id}\n"
            f"Client: {client_name}\n"
            f"First query all findings, then generate the full report."
        )
    )

    messages = [system_msg] + list(state.get("messages", [])[-5:]) + [task_msg]

    await limiter.acquire()
    try:
        response = await llm_with_tools.ainvoke(messages)
    except Exception as e:
        logger.error("Reporter agent LLM call failed: %s", e)
        return {
            "messages": [AIMessage(content=f"[REPORTER ERROR] {e}")],
            "action_history": [f"reporter: error - {e}"],
        }

    return {
        "messages": [response],
        "is_finished": True,
        "action_history": [f"reporter: generated report for {engagement_id}"],
        "audit_log": [log_agent_action("reporter", "report", engagement_id)],
    }
