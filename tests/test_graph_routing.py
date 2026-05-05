from langchain_core.messages import AIMessage, ToolMessage

from pen_agents.graph import route_after_tools


def test_route_after_tools_uses_active_agent_without_message_name() -> None:
    state = {
        "active_agent": "recon",
        "messages": [
            AIMessage(
                content="",
                tool_calls=[{"name": "execute_command", "args": {"command": "true"}, "id": "call-1"}],
            ),
            ToolMessage(content="ok", tool_call_id="call-1"),
        ],
    }

    assert route_after_tools(state) == "recon"


def test_route_after_tools_keeps_message_name_fallback() -> None:
    state = {
        "active_agent": None,
        "messages": [
            AIMessage(content="", name="scanner"),
            ToolMessage(content="ok", tool_call_id="call-1"),
        ],
    }

    assert route_after_tools(state) == "scanner"
