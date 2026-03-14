"""DeepSeek LLM instance management."""

from __future__ import annotations

import logging
from typing import Optional

from langchain_deepseek import ChatDeepSeek

from pen_agents.core.config import get_config

logger = logging.getLogger(__name__)

# Cached LLM instances
_reasoning_llm: Optional[ChatDeepSeek] = None
_chat_llm: Optional[ChatDeepSeek] = None


def get_reasoning_llm() -> ChatDeepSeek:
    """Get DeepSeek reasoning model (for Commander, Exploit Agent).

    Uses deepseek-reasoner for complex planning and analysis tasks.
    """
    global _reasoning_llm
    if _reasoning_llm is None:
        config = get_config()
        _reasoning_llm = ChatDeepSeek(
            model=config.deepseek_reasoning_model,
            api_key=config.primary_api_key,
            base_url=config.primary_base_url,
            temperature=0.0,
            max_tokens=8192,
        )
        logger.info("Initialized reasoning LLM: %s", config.deepseek_reasoning_model)
    return _reasoning_llm


def get_chat_llm() -> ChatDeepSeek:
    """Get DeepSeek chat model (for Advisor, Recon, Scanner, etc.).

    Uses deepseek-chat for general tasks with faster response.
    """
    global _chat_llm
    if _chat_llm is None:
        config = get_config()
        _chat_llm = ChatDeepSeek(
            model=config.deepseek_chat_model,
            api_key=config.primary_api_key,
            base_url=config.primary_base_url,
            temperature=0.0,
            max_tokens=8192,
        )
        logger.info("Initialized chat LLM: %s", config.deepseek_chat_model)
    return _chat_llm


def get_llm_for_agent(agent_role: str) -> ChatDeepSeek:
    """Get the appropriate LLM for a given agent role.

    Commander and Exploit agents use the reasoning model.
    All other agents use the chat model.
    """
    from pen_agents.core.constants import AgentRole

    reasoning_agents = {AgentRole.COMMANDER, AgentRole.EXPLOIT}
    if agent_role in reasoning_agents:
        return get_reasoning_llm()
    return get_chat_llm()
