"""Configuration management using Pydantic Settings."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class AgentConfig(BaseSettings):
    """Central configuration loaded from environment variables / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- DeepSeek LLM ---
    deepseek_api_key: str = ""
    deepseek_base_url: str = "https://api.deepseek.com/v1"
    deepseek_reasoning_model: str = "deepseek-reasoner"
    deepseek_chat_model: str = "deepseek-chat"

    # --- Alternative: SiliconFlow ---
    siliconflow_api_key: str = ""
    siliconflow_base_url: str = "https://api.siliconflow.cn/v1"

    # --- Rate Limiting ---
    deepseek_requests_per_second: float = 2.0
    target_requests_per_second: float = 10.0

    # --- Docker ---
    docker_image: str = "pen-agents-kali:latest"
    docker_network: str = "host"
    docker_timeout: int = 180
    docker_workspace: str = "/workspace"

    # --- Observability ---
    langfuse_public_key: str = ""
    langfuse_secret_key: str = ""
    langfuse_host: str = "https://cloud.langfuse.com"

    # --- Storage ---
    evidence_db_path: str = "./evidence/evidence.db"
    workspace_path: str = "./workspace"

    # --- Agent Behavior ---
    max_recent_tool_messages: int = 15
    consecutive_failure_threshold: int = 3
    advisor_consultation_interval: int = 5
    max_total_iterations: int = 100

    @property
    def primary_api_key(self) -> str:
        """Return the primary API key (DeepSeek or SiliconFlow fallback)."""
        return self.deepseek_api_key or self.siliconflow_api_key

    @property
    def primary_base_url(self) -> str:
        """Return the primary base URL."""
        if self.deepseek_api_key:
            return self.deepseek_base_url
        return self.siliconflow_base_url

    @property
    def evidence_db_full_path(self) -> Path:
        return Path(self.evidence_db_path).resolve()

    @property
    def workspace_full_path(self) -> Path:
        return Path(self.workspace_path).resolve()


# Singleton instance
_config: Optional[AgentConfig] = None


def get_config() -> AgentConfig:
    """Get or create the global config singleton."""
    global _config
    if _config is None:
        _config = AgentConfig()
    return _config
