"""Ownership verification agent generating and evaluating private challenge questions."""

from typing import Any

from ai_agents import AgentReadiness, BaseAgent
from backend.errors import ConfigurationError


class VerificationAgent(BaseAgent):
    """Generates hidden-detail verification questions and evaluates claimant answers."""

    name = "verification_agent"
    provider = "Google Gemini API"

    def readiness(self) -> AgentReadiness:
        configured = self.settings.get_integration_status()["gemini_configured"]
        details = (
            "Gemini API key configured for ownership verification."
            if configured
            else "Missing GEMINI_API_KEY."
        )
        return AgentReadiness(
            name=self.name,
            configured=configured,
            provider=self.provider,
            details=details,
        )

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.readiness().configured:
            raise ConfigurationError("VerificationAgent requires GEMINI_API_KEY.")
        raise NotImplementedError("Ownership verification pipeline will be implemented in Stage 2.")
