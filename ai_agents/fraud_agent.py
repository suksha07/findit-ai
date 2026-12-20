"""Fraud and suspicious-claim detection agent."""

from typing import Any

from ai_agents import AgentReadiness, BaseAgent
from backend.errors import ConfigurationError


class FraudDetectionAgent(BaseAgent):
    """Evaluates claim velocity, answer consistency, and duplicate-claim anomalies."""

    name = "fraud_agent"
    provider = "Google Gemini API & Firestore Signals"

    def readiness(self) -> AgentReadiness:
        status = self.settings.get_integration_status()
        configured = status["gemini_configured"] and status["firebase_admin_configured"]
        details = (
            "Configured for claim anomaly scoring."
            if configured
            else "Requires GEMINI_API_KEY and Firebase Admin configuration."
        )
        return AgentReadiness(
            name=self.name,
            configured=configured,
            provider=self.provider,
            details=details,
        )

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.readiness().configured:
            raise ConfigurationError(
                "FraudDetectionAgent requires GEMINI_API_KEY and Firebase configuration."
            )
        raise NotImplementedError("Fraud scoring pipeline will be implemented in Stage 2.")
