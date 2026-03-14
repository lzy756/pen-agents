"""LangGraph state graph construction and routing logic.

This is the core orchestration module that defines:
- The multi-agent workflow graph
- Conditional routing between agents
- Tool execution node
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

logger = logging.getLogger(__name__)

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
        if agent in ("recon", "scanner", "exploit", "validator", "reporter"):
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
    based on message name tracking.
    """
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


def build_graph() -> StateGraph:
    """Build the complete LangGraph state graph for penetration testing.

    Graph structure:
        commander ──┬──► advisor ──► commander
                    ├──► recon ──┬──► tools ──► (back to calling agent)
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

    # === Reporter → END ===
    workflow.add_conditional_edges(
        "reporter",
        route_after_specialist,
        {
            "tools": "tools",
            "commander": END,  # Reporter finishing means we're done
        },
    )

    # === Tools → back to calling agent ===
    workflow.add_conditional_edges(
        "tools",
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
    """Build and compile the graph, ready for execution.

    Accepts optional kwargs for compile() such as checkpointer.
    """
    workflow = build_graph()
    return workflow.compile(**kwargs)
