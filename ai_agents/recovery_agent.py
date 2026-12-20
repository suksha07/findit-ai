"""Safe item recovery and handoff coordination agent."""

from typing import Any

from ai_agents import AgentReadiness, BaseAgent
from backend.errors import ConfigurationError


class RecoveryAgent(BaseAgent):
    """Suggests safe public handoff locations and tracks confirmed return codes."""

    name = "recovery_agent"
    provider = "Google Maps Platform & Gemini API"

    def readiness(self) -> AgentReadiness:
        status = self.settings.get_integration_status()
        configured = status["maps_configured"]
        details = (
            "Google Maps API key configured for safe handoff spots."
            if configured
            else "Missing GOOGLE_MAPS_API_KEY."
        )
        return AgentReadiness(
            name=self.name,
            configured=configured,
            provider=self.provider,
            details=details,
        )

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.readiness().configured:
            raise ConfigurationError("RecoveryAgent requires GOOGLE_MAPS_API_KEY.")
        raise NotImplementedError("Safe recovery coordination will be implemented in Stage 2.")
