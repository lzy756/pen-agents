"""LangGraph state definition for penetration testing workflow."""

from __future__ import annotations

import logging
from operator import add
from typing import Annotated, Any, Optional, Sequence, TypedDict

from langchain_core.messages import (
    BaseMessage,
    HumanMessage,
    ToolMessage,
)

from pen_agents.core.constants import MAX_RECENT_TOOL_MESSAGES

logger = logging.getLogger(__name__)


def _overwrite(left: Any, right: Any) -> Any:
    """Reducer that always takes the newest value (right overwrites left)."""
    return right


def compress_messages(
    left: Sequence[BaseMessage],
    right: Sequence[BaseMessage],
) -> Sequence[BaseMessage]:
    """Merge message sequences with compression for old tool messages.

    Keeps all non-tool messages and the most recent N tool messages.
    Older tool messages are replaced with a summary to prevent context explosion.
    """
    all_messages = list(left) + list(right)

    # Find indices of all tool messages
    tool_indices = [i for i, m in enumerate(all_messages) if isinstance(m, ToolMessage)]

    if len(tool_indices) <= MAX_RECENT_TOOL_MESSAGES:
        return all_messages

    # Indices of old tool messages to compress
    old_tool_indices = set(tool_indices[:-MAX_RECENT_TOOL_MESSAGES])

    # Build compressed list
    compressed: list[BaseMessage] = []
    summary_parts: list[str] = []

    for i, msg in enumerate(all_messages):
        if i in old_tool_indices:
            # Collect old tool message content for summary
            content = msg.content if isinstance(msg.content, str) else str(msg.content)
            truncated = content[:200] + "..." if len(content) > 200 else content
            summary_parts.append(truncated)
        else:
            # If we have accumulated summaries, flush them before this message
            if summary_parts:
                summary_text = (
                    "[Historical Tool Outputs Summary]\n"
                    + "\n---\n".join(summary_parts[-5:])  # Keep last 5 summaries
                )
                compressed.append(HumanMessage(content=summary_text))
                summary_parts.clear()
            compressed.append(msg)

    # Flush any remaining summaries
    if summary_parts:
        summary_text = (
            "[Historical Tool Outputs Summary]\n"
            + "\n---\n".join(summary_parts[-5:])
        )
        compressed.append(HumanMessage(content=summary_text))

    logger.debug(
        "Compressed messages: %d -> %d (removed %d old tool messages)",
        len(all_messages),
        len(compressed),
        len(old_tool_indices),
    )
    return compressed

class PenTestState(TypedDict):
    """Global state for the penetration testing workflow."""

    # === LangGraph Message Stream ===
    messages: Annotated[Sequence[BaseMessage], compress_messages]
    commander_memory: Annotated[str, _overwrite]

    # === Engagement Metadata ===
    engagement_id: str
    engagement_config: dict[str, Any]  # {target, scope, authorization, client...}

    # === Phase Control ===
    current_phase: Annotated[str, _overwrite]
    phase_history: Annotated[list[dict[str, Any]], add]

    # === Scope & Targets ===
    scope: dict[str, Any]  # {in_scope: [], out_of_scope: []}
    targets: list[dict[str, Any]]
    current_target: Optional[dict[str, Any]]

    # === Findings & Evidence ===
    findings: Annotated[list[dict[str, Any]], add]
    evidence_store: Annotated[list[dict[str, Any]], add]
    recon_results: Annotated[Optional[dict[str, Any]], _overwrite]
    scan_results: Annotated[Optional[dict[str, Any]], _overwrite]

    # === Execution Control ===
    is_finished: Annotated[bool, _overwrite]
    pending_task: Annotated[Optional[dict[str, Any]], _overwrite]
    active_agent: Annotated[Optional[str], _overwrite]
    action_history: Annotated[list[str], add]

    # === Intelligent Routing (from CHYing pattern) ===
    consecutive_failures: Annotated[int, _overwrite]
    request_advisor_help: Annotated[bool, _overwrite]
    last_advisor_at_failures: Annotated[int, _overwrite]
    advisor_suggestion: Annotated[Optional[str], _overwrite]

    # === Audit ===
    audit_log: Annotated[list[dict[str, Any]], add]
    start_time: Optional[float]

    # === Statistics ===
    total_findings: Annotated[int, _overwrite]
    critical_count: Annotated[int, _overwrite]
    high_count: Annotated[int, _overwrite]
    medium_count: Annotated[int, _overwrite]
    low_count: Annotated[int, _overwrite]


def create_initial_state(
    engagement_id: str,
    target: str,
    scope_config: dict[str, Any],
    engagement_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create the initial PenTestState dictionary."""
    import time

    return {
        "messages": [],
        "commander_memory": "",
        "engagement_id": engagement_id,
        "engagement_config": engagement_config or {"target": target},
        "current_phase": "PRE_ENGAGEMENT",
        "phase_history": [],
        "scope": scope_config,
        "targets": [{"url": target, "status": "pending"}],
        "current_target": {"url": target, "status": "active"},
        "findings": [],
        "evidence_store": [],
        "recon_results": None,
        "scan_results": None,
        "is_finished": False,
        "pending_task": None,
        "active_agent": None,
        "action_history": [],
        "consecutive_failures": 0,
        "request_advisor_help": False,
        "last_advisor_at_failures": 0,
        "advisor_suggestion": None,
        "audit_log": [],
        "start_time": time.time(),
        "total_findings": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
    }
