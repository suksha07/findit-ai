"""Image analysis agent using Google Cloud Vision and Gemini multimodal models."""

from typing import Any

from ai_agents import AgentReadiness, BaseAgent
from backend.errors import ConfigurationError


class ImageAnalysisAgent(BaseAgent):
    """Extracts visual labels, colors, brands, and OCR text from item photos."""

    name = "image_agent"
    provider = "Google Cloud Vision & Gemini API"

    def readiness(self) -> AgentReadiness:
        status = self.settings.get_integration_status()
        configured = status["vision_configured"] or status["gemini_configured"]
        details = (
            "Configured for visual feature extraction."
            if configured
            else "Missing GOOGLE_APPLICATION_CREDENTIALS and GEMINI_API_KEY."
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
                "ImageAnalysisAgent requires Google Cloud Vision or Gemini API credentials."
            )
        from backend.ai_agents.image_matcher import evaluate_image_match
        from backend.firebase import firebase_manager

        res = await evaluate_image_match(
            dict(payload.get("lost_report") or {}),
            dict(payload.get("found_report") or {}),
            firebase_mgr=firebase_manager,
            settings=self.settings,
        )
        return {
            "available": res.available,
            "score": res.score,
            "status": res.status,
            "reason": res.reason,
            "conflict": res.conflict,
        }
