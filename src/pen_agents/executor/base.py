"""Base executor abstraction for command execution."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class ExecutionResult:
    """Result of a command or code execution."""

    exit_code: int
    stdout: str
    stderr: str
    command: str
    timeout: bool = False
    duration_ms: float = 0.0

    @property
    def success(self) -> bool:
        return self.exit_code == 0 and not self.timeout

    @property
    def output(self) -> str:
        """Combined output (stdout + stderr if present)."""
        parts = []
        if self.stdout.strip():
            parts.append(self.stdout.strip())
        if self.stderr.strip():
            parts.append(f"[STDERR]\n{self.stderr.strip()}")
        if self.timeout:
            parts.append("[TIMEOUT] Command execution timed out")
        return "\n".join(parts) if parts else "(no output)"

    def truncated_output(self, max_length: int = 8000) -> str:
        """Get output truncated to max_length."""
        out = self.output
        if len(out) <= max_length:
            return out
        half = max_length // 2
        return (
            out[:half]
            + f"\n\n... [TRUNCATED {len(out) - max_length} chars] ...\n\n"
            + out[-half:]
        )


class BaseExecutor(ABC):
    """Abstract base class for command executors."""

    @abstractmethod
    async def execute(self, command: str, timeout: int = 120) -> ExecutionResult:
        """Execute a shell command and return the result."""
        ...

    @abstractmethod
    async def execute_python(self, code: str, timeout: int = 120) -> ExecutionResult:
        """Execute Python code in a sandbox and return the result."""
        ...

    @abstractmethod
    async def is_available(self) -> bool:
        """Check if the executor is available and ready."""
        ...

    @abstractmethod
    async def cleanup(self) -> None:
        """Clean up resources."""
        ...
