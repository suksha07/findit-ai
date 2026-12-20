"""Modular AI agent package for FindIt.AI."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from backend.config import Settings, get_settings


@dataclass(frozen=True)
class AgentReadiness:
    """Reports whether an agent's required API credentials are configured."""

    name: str
    configured: bool
    provider: str
    details: str


class BaseAgent(ABC):
    """Base contract for all FindIt.AI domain agents."""

    name: str = "base_agent"
    provider: str = "unassigned"

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    @abstractmethod
    def readiness(self) -> AgentReadiness:
        """Return real credential and configuration readiness for this agent."""

    @abstractmethod
    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute the agent's primary workflow against configured AI services."""
