"""Executor factory for creating the appropriate executor."""

from __future__ import annotations

import logging
from typing import Optional

from pen_agents.executor.base import BaseExecutor
from pen_agents.executor.docker_native import DockerNativeExecutor

logger = logging.getLogger(__name__)

# Singleton executor instance
_executor: Optional[BaseExecutor] = None


async def get_executor() -> BaseExecutor:
    """Get or create the global executor instance.

    Automatically selects the best available executor:
    1. DockerNativeExecutor (preferred)
    """
    global _executor
    if _executor is not None:
        return _executor

    # Try Docker native executor
    executor = DockerNativeExecutor()
    if await executor.is_available():
        _executor = executor
        logger.info("Using DockerNativeExecutor")
        return _executor

    raise RuntimeError(
        "No executor available. Please ensure Docker is installed and running."
    )


async def cleanup_executor() -> None:
    """Clean up the global executor."""
    global _executor
    if _executor is not None:
        await _executor.cleanup()
        _executor = None
