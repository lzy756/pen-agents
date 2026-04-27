from langchain_core.messages import AIMessage, HumanMessage

from pen_agents.agents.commander import (
    _select_recent_messages,
    parse_commander_memory_update,
    strip_commander_memory_update,
)
from pen_agents.core.constants import COMMANDER_MEMORY_UPDATE_END, COMMANDER_MEMORY_UPDATE_START
from pen_agents.prompts.prompts_book import build_commander_context
from pen_agents.state import create_initial_state


def test_initial_state_has_commander_memory() -> None:
    state = create_initial_state(
        engagement_id="eng-1",
        target="https://example.test",
        scope_config={"in_scope": ["https://example.test"]},
    )

    assert state["commander_memory"] == ""


def test_parse_and_strip_commander_memory_update() -> None:
    content = (
        f"{COMMANDER_MEMORY_UPDATE_START}\n"
        "## Key Facts\n"
        "- Recon started\n"
        f"{COMMANDER_MEMORY_UPDATE_END}\n\n"
        "[DISPATCH_TASK]\n"
        "agent: recon\n"
        "task: |\n"
        "  Continue recon\n"
        "[/DISPATCH_TASK]"
    )

    assert parse_commander_memory_update(content) == "## Key Facts\n- Recon started"
    stripped = strip_commander_memory_update(content)
    assert COMMANDER_MEMORY_UPDATE_START not in stripped
    assert "[DISPATCH_TASK]" in stripped


def test_select_recent_messages_respects_count_and_char_budget() -> None:
    messages = [
        HumanMessage(content="old"),
        AIMessage(content="middle"),
        HumanMessage(content="recent-1"),
        AIMessage(content="recent-2"),
    ]

    selected = _select_recent_messages(messages, max_messages=3, max_chars=16)

    assert [m.content for m in selected] == ["recent-1", "recent-2"]


def test_build_commander_context_includes_structured_sections() -> None:
    state = {
        "current_phase": "SCANNING",
        "engagement_id": "eng-1",
        "scope": {"in_scope": ["https://example.test"], "out_of_scope": ["https://out.test"]},
        "current_target": {"url": "https://example.test"},
        "pending_task": {"agent": "scanner", "task": "Scan target"},
        "consecutive_failures": 2,
        "request_advisor_help": False,
        "action_history": [f"action-{i}" for i in range(120)],
        "advisor_suggestion": "Validate high confidence findings first.",
        "recon_results": {"technologies": ["nginx"], "open_ports": ["443/tcp"]},
        "scan_results": {"vulnerabilities": [{"type": "SQLi", "confidence": "HIGH"}]},
        "findings": [
            {
                "id": 1,
                "severity": "HIGH",
                "type": "SQLi",
                "title": "SQL injection",
                "location": "/search",
            }
        ],
    }

    context = build_commander_context(state)

    assert "[ENGAGEMENT]" in context
    assert "[EXECUTION]" in context
    assert "[RECENT_ACTIONS]" in context
    assert "[RECON_RESULTS]" in context
    assert "[SCAN_RESULTS]" in context
    assert "[FINDINGS_SUMMARY]" in context
    assert "action-20" in context
    assert "action-0" not in context
