"""LangGraph state graph construction and routing logic.

This is the core orchestration module that defines:
- The multi-agent workflow graph
- Conditional routing between agents
- Tool execution node with post-processing (failure detection)
- Phase transition logic
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from langchain_core.messages import AIMessage, ToolMessage
from langgraph.graph import END, StateGraph
from langgraph.prebuilt import ToolNode

from pen_agents.agents.advisor import advisor_node
from pen_agents.agents.commander import commander_node
from pen_agents.agents.exploit import EXPLOIT_TOOLS, exploit_agent_node
from pen_agents.agents.recon import RECON_TOOLS, recon_agent_node
from pen_agents.agents.reporter import REPORTER_TOOLS, reporter_agent_node
from pen_agents.agents.scanner import SCANNER_TOOLS, scanner_agent_node
from pen_agents.agents.validator import VALIDATOR_TOOLS, validator_agent_node
from pen_agents.state import PenTestState
from pen_agents.utils.failure_detector import detect_failure, update_failure_count

logger = logging.getLogger(__name__)

SPECIALIST_AGENTS = ("recon", "scanner", "exploit", "validator", "reporter")

# Collect all unique tools for the shared tool node
ALL_TOOLS = list(
    {t.name: t for t in (
        RECON_TOOLS + SCANNER_TOOLS + EXPLOIT_TOOLS + VALIDATOR_TOOLS + REPORTER_TOOLS
    )}.values()
)


def route_after_commander(
    state: dict[str, Any],
) -> Literal["advisor", "recon", "scanner", "exploit", "validator", "reporter", "end"]:
    """Route from Commander to the appropriate next node.

    Decision logic:
    1. If finished → end
    2. If advisor help requested → advisor
    3. If pending task → route to specified agent
    4. If in REPORTING phase → reporter
    5. Default → advisor (for guidance)
    """
    if state.get("is_finished"):
        return "end"

    if state.get("request_advisor_help"):
        return "advisor"

    pending_task = state.get("pending_task")
    if pending_task:
        agent = pending_task.get("agent", "").lower()
        if agent in SPECIALIST_AGENTS:
            return agent
        logger.warning("Unknown agent in dispatch: %s, falling back to advisor", agent)
        return "advisor"

    # Phase-based defaults
    phase = state.get("current_phase", "")
    if phase == "REPORTING":
        return "reporter"

    return "advisor"


def route_after_specialist(
    state: dict[str, Any],
) -> Literal["tools", "commander"]:
    """Route from a specialist agent: if tool calls pending → tools, else → commander."""
    messages = state.get("messages", [])
    if not messages:
        return "commander"

    last_msg = messages[-1]
    if isinstance(last_msg, AIMessage) and last_msg.tool_calls:
        return "tools"

    return "commander"


def route_after_tools(
    state: dict[str, Any],
) -> Literal["commander", "recon", "scanner", "exploit", "validator", "reporter"]:
    """Route after tool execution.

    Returns to the agent that initiated the tool call for potential follow-up,
    based on explicit state tracking. Message name tracking is retained as a
    compatibility fallback for older checkpoints.
    """
    active_agent = state.get("active_agent")
    if active_agent in SPECIALIST_AGENTS:
        return active_agent

    messages = state.get("messages", [])

    # Find the last AI message before the tool messages to determine which agent called
    for msg in reversed(messages):
        if isinstance(msg, ToolMessage):
            continue
        if isinstance(msg, AIMessage):
            name = getattr(msg, "name", None) or ""
            if name in ("recon", "scanner", "exploit", "validator", "reporter"):
                return name
            break

    # Default: return to commander for re-evaluation
    return "commander"


def post_tools_node(state: dict[str, Any]) -> dict[str, Any]:
    """Post-tool processing: failure detection and consecutive failure tracking.

    Inspects the most recent ToolMessage outputs, detects failures,
    and updates consecutive_failures / request_advisor_help in state.
    """
    messages = state.get("messages", [])

    # Collect the most recent contiguous ToolMessage outputs
    tool_outputs: list[str] = []
    for msg in reversed(messages):
        if isinstance(msg, ToolMessage):
            content = msg.content if isinstance(msg.content, str) else str(msg.content)
            tool_outputs.append(content)
        else:
            break

    if not tool_outputs:
        return {}

    combined_output = "\n".join(tool_outputs)
    is_failure = detect_failure(combined_output)
    return update_failure_count(state, is_failure)


def build_graph() -> StateGraph:
    """Build the complete LangGraph state graph for penetration testing.

    Graph structure:
        commander ──┬──► advisor ──► commander
                    ├──► recon ──┬──► tools ──► post_tools ──► (back to calling agent)
                    ├──► scanner ─┤
                    ├──► exploit ──┤
                    ├──► validator ┤
                    └──► reporter ──► END
    """
    workflow = StateGraph(PenTestState)

    # === Add Nodes ===
    workflow.add_node("commander", commander_node)
    workflow.add_node("advisor", advisor_node)
    workflow.add_node("recon", recon_agent_node)
    workflow.add_node("scanner", scanner_agent_node)
    workflow.add_node("exploit", exploit_agent_node)
    workflow.add_node("validator", validator_agent_node)
    workflow.add_node("reporter", reporter_agent_node)
    workflow.add_node("tools", ToolNode(ALL_TOOLS))
    workflow.add_node("post_tools", post_tools_node)

    # === Entry Point ===
    workflow.set_entry_point("commander")

    # === Commander Routing ===
    workflow.add_conditional_edges(
        "commander",
        route_after_commander,
        {
            "advisor": "advisor",
            "recon": "recon",
            "scanner": "scanner",
            "exploit": "exploit",
            "validator": "validator",
            "reporter": "reporter",
            "end": END,
        },
    )

    # === Advisor → Commander (advice flows back) ===
    workflow.add_edge("advisor", "commander")

    # === Specialist Agents → tools or commander ===
    for agent_name in ["recon", "scanner", "exploit", "validator"]:
        workflow.add_conditional_edges(
            agent_name,
            route_after_specialist,
            {
                "tools": "tools",
                "commander": "commander",
            },
        )

    # === Reporter → tools or commander ===
    # Reporter routes back to commander (not END) so that:
    # - On success: reporter sets is_finished=True, commander routes to END
    # - On failure: commander can re-dispatch or handle the error
    workflow.add_conditional_edges(
        "reporter",
        route_after_specialist,
        {
            "tools": "tools",
            "commander": "commander",
        },
    )

    # === Tools → post_tools (failure detection) → back to calling agent ===
    workflow.add_edge("tools", "post_tools")
    workflow.add_conditional_edges(
        "post_tools",
        route_after_tools,
        {
            "commander": "commander",
            "recon": "recon",
            "scanner": "scanner",
            "exploit": "exploit",
            "validator": "validator",
            "reporter": "reporter",
        },
    )

    return workflow


def compile_graph(**kwargs):
    """Build and compile the graph without checkpointer (for testing).

    Accepts optional kwargs for compile() such as checkpointer.
    """
    workflow = build_graph()
    return workflow.compile(**kwargs)


async def compile_graph_async(
    checkpoint_path: str = "./evidence/checkpoints.db",
    **kwargs,
):
    """Build and compile the graph with async SQLite checkpointer.

    Enables crash recovery — interrupted engagements can resume from
    the last checkpoint by re-running with the same thread_id.
    """
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    checkpointer = AsyncSqliteSaver.from_conn_string(checkpoint_path)
    workflow = build_graph()
    return workflow.compile(checkpointer=checkpointer, **kwargs)
