"""Docker-native executor using subprocess to call docker CLI."""

from __future__ import annotations

import asyncio
import logging
import time

from pen_agents.core.config import get_config
from pen_agents.executor.base import BaseExecutor, ExecutionResult

logger = logging.getLogger(__name__)


class DockerNativeExecutor(BaseExecutor):
    """Execute commands inside a Docker container using docker CLI.

    Uses a persistent Kali Linux container for penetration testing tools.
    """

    def __init__(
        self,
        image: str | None = None,
        container_name: str = "pen-agents-kali",
        network: str | None = None,
        workspace_mount: str | None = None,
    ):
        config = get_config()
        self.image = image or config.docker_image
        self.container_name = container_name
        self.network = network or config.docker_network
        self.workspace_mount = workspace_mount or str(config.workspace_full_path)
        self._container_started = False

    async def _ensure_container(self) -> None:
        """Ensure the Docker container is running."""
        if self._container_started:
            return

        # Check if container already exists and is running
        check = await asyncio.create_subprocess_exec(
            "docker", "inspect", "-f", "{{.State.Running}}", self.container_name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await check.communicate()

        if check.returncode == 0 and stdout.strip() == b"true":
            self._container_started = True
            logger.info("Container %s already running", self.container_name)
            return

        # Remove stopped container if exists
        await asyncio.create_subprocess_exec(
            "docker", "rm", "-f", self.container_name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        # Start new container
        cmd = [
            "docker", "run", "-d",
            "--name", self.container_name,
            "--network", self.network,
            "-v", f"{self.workspace_mount}:/workspace",
            "-w", "/workspace",
            self.image,
            "tail", "-f", "/dev/null",  # Keep container running
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()

        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to start Docker container: {stderr.decode()}"
            )

        self._container_started = True
        logger.info("Started container %s from image %s", self.container_name, self.image)

    async def execute(self, command: str, timeout: int = 120) -> ExecutionResult:
        """Execute a shell command inside the Docker container.

        If execution fails with a container-related error, resets the container
        state and retries once.
        """
        await self._ensure_container()
        result = await self._execute_inner(command, timeout)

        # If the command failed due to a container issue, retry once
        if result.exit_code != 0 and "is not running" in result.stderr:
            logger.warning("Container not running, attempting recovery...")
            self._container_started = False
            await self._ensure_container()
            result = await self._execute_inner(command, timeout)

        return result

    async def _execute_inner(self, command: str, timeout: int) -> ExecutionResult:
        """Inner execution logic (no retry)."""
        start = time.monotonic()

        cmd = [
            "docker", "exec", self.container_name,
            "bash", "-c", command,
        ]

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
            duration_ms = (time.monotonic() - start) * 1000

            return ExecutionResult(
                exit_code=proc.returncode or 0,
                stdout=stdout.decode("utf-8", errors="replace"),
                stderr=stderr.decode("utf-8", errors="replace"),
                command=command,
                duration_ms=duration_ms,
            )

        except asyncio.TimeoutError:
            # Kill the process if it was created
            try:
                proc.kill()  # type: ignore[possibly-undefined]
            except Exception:
                pass
            duration_ms = (time.monotonic() - start) * 1000
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=f"Command timed out after {timeout}s",
                command=command,
                timeout=True,
                duration_ms=duration_ms,
            )

    async def execute_python(self, code: str, timeout: int = 120) -> ExecutionResult:
        """Execute Python code inside the Docker container."""
        # Write code to a temp file and execute it
        import base64

        encoded = base64.b64encode(code.encode()).decode()
        wrapper_cmd = (
            f"echo '{encoded}' | base64 -d > /tmp/_poc.py && "
            f"python3 /tmp/_poc.py 2>&1"
        )
        return await self.execute(wrapper_cmd, timeout=timeout)

    async def is_available(self) -> bool:
        """Check if Docker is available."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker", "version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await proc.communicate()
            return proc.returncode == 0
        except FileNotFoundError:
            return False

    async def cleanup(self) -> None:
        """Stop and remove the container."""
        if self._container_started:
            await asyncio.create_subprocess_exec(
                "docker", "stop", self.container_name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.create_subprocess_exec(
                "docker", "rm", self.container_name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._container_started = False
            logger.info("Cleaned up container %s", self.container_name)
