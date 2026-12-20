"""Intelligent lost-and-found matching agent."""

from typing import Any

from ai_agents import AgentReadiness, BaseAgent
from backend.errors import ConfigurationError


class MatchingAgent(BaseAgent):
    """Scores candidate matches across images, descriptions, timestamps, and locations."""

    name = "matching_agent"
    provider = "Google Gemini API & Maps Platform"

    def readiness(self) -> AgentReadiness:
        status = self.settings.get_integration_status()
        configured = status["gemini_configured"]
        details = (
            f"Ready with Gemini model {self.settings.gemini_model}."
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
            raise ConfigurationError("MatchingAgent requires GEMINI_API_KEY.")
        from backend.ai_agents.matching_engine import MatchingEngine

        engine = MatchingEngine(settings=self.settings)
        lost_doc = dict(payload.get("lost_report") or {})
        found_doc = dict(payload.get("found_report") or {})
        result = await engine.evaluate_pair(lost_doc, found_doc, allow_gemini=True)
        return {
            "overall_score": result.overall_score,
            "match_label": result.match_label,
            "score_components": result.score_components,
            "positive_reasons": result.positive_reasons,
            "conflicting_info": result.conflicting_info,
            "algorithm_version": result.algorithm_version,
        }
