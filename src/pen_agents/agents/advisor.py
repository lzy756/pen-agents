"""Advisor Agent - Strategic security consultant (no tool execution)."""

from __future__ import annotations

import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import AgentRole
from pen_agents.model import get_llm_for_agent
from pen_agents.prompts.prompts_book import ADVISOR_SYSTEM_PROMPT, build_advisor_context
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)


async def advisor_node(state: dict[str, Any]) -> dict[str, Any]:
    """Advisor agent node for LangGraph.

    Provides strategic analysis and recommendations without executing tools.
    """
    llm = get_llm_for_agent(AgentRole.ADVISOR)
    limiter = get_llm_limiter()

    # Build prompt with skills if available
    system_prompt = ADVISOR_SYSTEM_PROMPT

    # Try to load relevant skills based on current context
    try:
        from pen_agents.skills.skill_loader import load_skills_for_context

        # Gather hint text from recent messages and scan results
        hint_parts = []
        scan_results = state.get("scan_results")
        if scan_results:
            hint_parts.append(str(scan_results)[:500])
        recon_results = state.get("recon_results")
        if recon_results:
            hint_parts.append(str(recon_results)[:500])
        # Last few messages
        for msg in state.get("messages", [])[-5:]:
            content = msg.content if isinstance(msg.content, str) else str(msg.content)
            hint_parts.append(content[:200])

        hint_text = "\n".join(hint_parts)
        if hint_text:
            skills_content = load_skills_for_context(hint_text)
            if skills_content:
                system_prompt += f"\n\n---\n\n# Loaded Knowledge Base\n\n{skills_content}"
    except Exception as e:
        logger.debug("Skills loading skipped: %s", e)

    # Build context
    context = build_advisor_context(state)
    system_msg = SystemMessage(content=system_prompt)
    context_msg = HumanMessage(content=f"[SITUATION REPORT]\n{context}")

    messages = [system_msg] + list(state.get("messages", [])[-10:]) + [context_msg]

    await limiter.acquire()
    try:
        response = await llm.ainvoke(messages)
    except Exception as e:
        logger.error("Advisor LLM call failed: %s", e)
        return {
            "messages": [AIMessage(content=f"[ADVISOR] Unable to provide advice: {e}")],
            "advisor_suggestion": None,
        }

    content = response.content if isinstance(response.content, str) else str(response.content)

    return {
        "messages": [AIMessage(content=content, name="advisor")],
        "advisor_suggestion": content,
        "request_advisor_help": False,
        "last_advisor_at_failures": state.get("consecutive_failures", 0),
        "action_history": [f"advisor: provided strategic guidance"],
        "audit_log": [log_agent_action("advisor", "advise", details=content[:200])],
    }
