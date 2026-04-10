"""DeepSeek LLM instance management."""

from __future__ import annotations

import logging
from typing import Optional

from langchain_deepseek import ChatDeepSeek

from pen_agents.core.config import get_config

logger = logging.getLogger(__name__)

# Cached LLM instance
_chat_llm: Optional[ChatDeepSeek] = None


def get_chat_llm() -> ChatDeepSeek:
    """Get DeepSeek chat model instance (singleton).

    All agents use deepseek-chat which supports function calling / tool_calls.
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
            max_retries=3,
        )
        logger.info("Initialized chat LLM: %s", config.deepseek_chat_model)
    return _chat_llm


def get_llm_for_agent(agent_role: str) -> ChatDeepSeek:
    """Get the LLM for any agent role.

    All agents use the chat model (deepseek-chat) which supports tool_calls.
    The agent_role parameter is kept for future per-agent model configuration.
    """
    return get_chat_llm()
