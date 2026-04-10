"""Commander Agent - Central coordinator for penetration testing."""

from __future__ import annotations

import logging
import re
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import (
    DISPATCH_TASK_END,
    DISPATCH_TASK_START,
    PHASE_TRANSITIONS,
    REQUEST_ADVISOR_HELP,
    AgentRole,
    Phase,
)
from pen_agents.model import get_llm_for_agent
from pen_agents.prompts.prompts_book import COMMANDER_SYSTEM_PROMPT, build_commander_context
from pen_agents.utils.common import log_agent_action
from pen_agents.utils.rate_limiter import get_llm_limiter

logger = logging.getLogger(__name__)


def parse_dispatch_task(content: str) -> dict[str, Any] | None:
    """Parse a DISPATCH_TASK block from Commander's output."""
    pattern = rf"{re.escape(DISPATCH_TASK_START)}\s*(.*?)\s*{re.escape(DISPATCH_TASK_END)}"
    match = re.search(pattern, content, re.DOTALL)
    if not match:
        return None

    block = match.group(1)
    task: dict[str, Any] = {}

    # Parse key-value pairs
    for line in block.split("\n"):
        line = line.strip()
        if line.startswith("agent:"):
            task["agent"] = line.split(":", 1)[1].strip()
        elif line.startswith("phase:"):
            task["phase"] = line.split(":", 1)[1].strip()
        elif line.startswith("priority:"):
            task["priority"] = line.split(":", 1)[1].strip()
        elif line.startswith("task:"):
            # Capture multi-line task description
            task_start = block.index("task:")
            task["task"] = block[task_start + 5:].strip().lstrip("|").strip()
            break

    return task if "agent" in task else None


async def commander_node(state: dict[str, Any]) -> dict[str, Any]:
    """Commander agent node for LangGraph.

    Plans and dispatches tasks to specialist agents.
    """
    llm = get_llm_for_agent(AgentRole.COMMANDER)
    limiter = get_llm_limiter()

    # Build system prompt with dynamic context
    context = build_commander_context(state)
    system_msg = SystemMessage(content=COMMANDER_SYSTEM_PROMPT)
    context_msg = HumanMessage(content=f"[CURRENT STATUS]\n{context}")

    # Compose messages
    messages = [system_msg] + list(state.get("messages", [])) + [context_msg]

    # Rate-limited LLM call
    await limiter.acquire()
    try:
        response = await llm.ainvoke(messages)
    except Exception as e:
        logger.error("Commander LLM call failed: %s", e)
        return {
            "messages": [AIMessage(content=f"[COMMANDER ERROR] LLM call failed: {e}")],
            "action_history": [f"commander: LLM error - {e}"],
        }

    content = response.content if isinstance(response.content, str) else str(response.content)

    # Parse dispatch task
    pending_task = parse_dispatch_task(content)
    request_help = REQUEST_ADVISOR_HELP in content

    # Check for phase transition (with validation)
    phase_update = {}
    current_phase = state.get("current_phase", "PRE_ENGAGEMENT")
    for phase_name in ["RECON", "SCANNING", "EXPLOITATION", "POST_EXPLOITATION", "REPORTING"]:
        if f"[PHASE_TRANSITION: {phase_name}]" in content:
            # Validate the transition is allowed
            try:
                current = Phase(current_phase)
                target = Phase(phase_name)
                allowed = PHASE_TRANSITIONS.get(current, [])
                if target in allowed:
                    phase_update = {
                        "current_phase": phase_name,
                        "phase_history": [{"from": current_phase, "to": phase_name}],
                    }
                else:
                    logger.warning(
                        "Invalid phase transition %s -> %s (allowed: %s), ignoring",
                        current_phase, phase_name, [p.value for p in allowed],
                    )
            except ValueError:
                # Unknown phase value, allow it as fallback
                phase_update = {
                    "current_phase": phase_name,
                    "phase_history": [{"from": current_phase, "to": phase_name}],
                }
            break

    # Check for finish signal
    is_finished = "[ENGAGEMENT_COMPLETE]" in content

    result: dict[str, Any] = {
        "messages": [AIMessage(content=content, name="commander")],
        "action_history": [f"commander: dispatched to {pending_task['agent'] if pending_task else 'none'}"],
        "audit_log": [log_agent_action("commander", "plan", details=content[:200])],
    }

    if pending_task:
        result["pending_task"] = pending_task
    if request_help:
        result["request_advisor_help"] = True
    if phase_update:
        result.update(phase_update)
    if is_finished:
        result["is_finished"] = True

    return result
