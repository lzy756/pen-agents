"""Async rate limiter for LLM API and target system requests."""

from __future__ import annotations

import asyncio
import logging
import time

logger = logging.getLogger(__name__)


class RateLimiter:
    """Token-bucket rate limiter for async operations."""

    def __init__(self, requests_per_second: float, name: str = "default"):
        self.name = name
        self.interval = 1.0 / requests_per_second if requests_per_second > 0 else 0
        self._last_request_time: float = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a request is allowed."""
        if self.interval <= 0:
            return

        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_time
            if elapsed < self.interval:
                wait_time = self.interval - elapsed
                logger.debug("[%s] Rate limiting: waiting %.2fs", self.name, wait_time)
                await asyncio.sleep(wait_time)
            self._last_request_time = time.monotonic()


# Pre-built limiters
_limiters: dict[str, RateLimiter] = {}


def get_llm_limiter() -> RateLimiter:
    """Get the LLM API rate limiter."""
    if "llm" not in _limiters:
        from pen_agents.core.config import get_config

        config = get_config()
        _limiters["llm"] = RateLimiter(
            config.deepseek_requests_per_second, name="deepseek"
        )
    return _limiters["llm"]


def get_target_limiter() -> RateLimiter:
    """Get the target system rate limiter."""
    if "target" not in _limiters:
        from pen_agents.core.config import get_config

        config = get_config()
        _limiters["target"] = RateLimiter(
            config.target_requests_per_second, name="target"
        )
    return _limiters["target"]
