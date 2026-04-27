"""Commander Agent - Central coordinator for penetration testing."""

from __future__ import annotations

import logging
import re
from typing import Any, Sequence

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage

from pen_agents.core.constants import (
    COMMANDER_MEMORY_MAX_CHARS,
    COMMANDER_MEMORY_UPDATE_END,
    COMMANDER_MEMORY_UPDATE_START,
    COMMANDER_RECENT_MESSAGES,
    COMMANDER_RECENT_MESSAGES_MAX_CHARS,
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


def _extract_block(content: str, start_marker: str, end_marker: str) -> str | None:
    pattern = rf"{re.escape(start_marker)}\s*(.*?)\s*{re.escape(end_marker)}"
    match = re.search(pattern, content, re.DOTALL)
    if not match:
        return None
    return match.group(1).strip()


def _strip_block(content: str, start_marker: str, end_marker: str) -> str:
    pattern = rf"{re.escape(start_marker)}\s*.*?\s*{re.escape(end_marker)}"
    return re.sub(pattern, "", content, flags=re.DOTALL).strip()


def _truncate_text(value: str, max_chars: int) -> str:
    if len(value) <= max_chars:
        return value

    if max_chars <= 100:
        return value[:max_chars]

    head_chars = max_chars // 3
    tail_chars = max_chars - head_chars - 80
    return (
        value[:head_chars]
        + f"\n...[truncated {len(value) - head_chars - tail_chars} chars]...\n"
        + value[-tail_chars:]
    )


def parse_commander_memory_update(content: str) -> str | None:
    """Parse a complete Commander memory replacement from model output."""
    return _extract_block(content, COMMANDER_MEMORY_UPDATE_START, COMMANDER_MEMORY_UPDATE_END)


def strip_commander_memory_update(content: str) -> str:
    """Remove the memory update block before storing the visible Commander message."""
    return _strip_block(content, COMMANDER_MEMORY_UPDATE_START, COMMANDER_MEMORY_UPDATE_END)


def _message_content_length(message: BaseMessage) -> int:
    content = message.content if isinstance(message.content, str) else str(message.content)
    return len(content)


def _select_recent_messages(
    messages: Sequence[BaseMessage],
    *,
    max_messages: int,
    max_chars: int,
) -> list[BaseMessage]:
    selected: list[BaseMessage] = []
    total_chars = 0

    for message in reversed(messages[-max_messages:]):
        message_chars = _message_content_length(message)
        if selected and total_chars + message_chars > max_chars:
            break
        selected.append(message)
        total_chars += message_chars

    selected.reverse()
    return selected


def parse_dispatch_task(content: str) -> dict[str, Any] | None:
    """Parse a DISPATCH_TASK block from Commander's output."""
    block = _extract_block(content, DISPATCH_TASK_START, DISPATCH_TASK_END)
    if block is None:
        return None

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

    # Build layered Commander context.
    context = build_commander_context(state)
    memory = state.get("commander_memory", "") or "No durable Commander memory recorded yet."
    memory = _truncate_text(memory, COMMANDER_MEMORY_MAX_CHARS)
    recent_messages = _select_recent_messages(
        list(state.get("messages", [])),
        max_messages=COMMANDER_RECENT_MESSAGES,
        max_chars=COMMANDER_RECENT_MESSAGES_MAX_CHARS,
    )

    system_msg = SystemMessage(content=COMMANDER_SYSTEM_PROMPT)
    memory_msg = HumanMessage(content=f"[CURRENT_COMMANDER_MEMORY]\n{memory}")
    context_msg = HumanMessage(content=f"[STRUCTURED_STATE]\n{context}")
    decision_msg = HumanMessage(
        content=(
            "[CURRENT_DECISION]\n"
            "Decide the next phase, task dispatch, advisor request, or completion status. "
            f"Always emit {COMMANDER_MEMORY_UPDATE_START} first."
        )
    )

    # Compose messages
    messages = [system_msg, memory_msg, context_msg] + recent_messages + [decision_msg]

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
    memory_update = parse_commander_memory_update(content)
    visible_content = strip_commander_memory_update(content)

    # Parse dispatch task
    pending_task = parse_dispatch_task(visible_content)
    request_help = REQUEST_ADVISOR_HELP in visible_content

    # Check for phase transition (with validation)
    phase_update = {}
    current_phase = state.get("current_phase", "PRE_ENGAGEMENT")
    for phase_name in ["RECON", "SCANNING", "EXPLOITATION", "POST_EXPLOITATION", "REPORTING"]:
        if f"[PHASE_TRANSITION: {phase_name}]" in visible_content:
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
    is_finished = "[ENGAGEMENT_COMPLETE]" in visible_content

    result: dict[str, Any] = {
        "messages": [AIMessage(content=visible_content, name="commander")],
        "action_history": [f"commander: dispatched to {pending_task['agent'] if pending_task else 'none'}"],
        "audit_log": [log_agent_action("commander", "plan", details=visible_content[:200])],
    }

    if memory_update:
        result["commander_memory"] = _truncate_text(memory_update, COMMANDER_MEMORY_MAX_CHARS)
    if pending_task:
        result["pending_task"] = pending_task
    if request_help:
        result["request_advisor_help"] = True
    if phase_update:
        result.update(phase_update)
    if is_finished:
        result["is_finished"] = True

    return result
