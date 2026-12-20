"""Notification orchestration agent integrating with n8n webhooks."""

from typing import Any

from ai_agents import AgentReadiness, BaseAgent
from backend.errors import ConfigurationError


class NotificationAgent(BaseAgent):
    """Dispatches match, verification, and recovery alerts via n8n workflows."""

    name = "notification_agent"
    provider = "n8n Webhook Automation"

    def readiness(self) -> AgentReadiness:
        configured = self.settings.get_integration_status()["n8n_configured"]
        details = (
            "n8n webhook URL configured."
            if configured
            else "Missing N8N_WEBHOOK_URL."
        )
        return AgentReadiness(
            name=self.name,
            configured=configured,
            provider=self.provider,
            details=details,
        )

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.readiness().configured:
            raise ConfigurationError("NotificationAgent requires N8N_WEBHOOK_URL.")
        from backend.services.n8n_service import n8n_service

        event_type = str(payload.get("event_type") or "potential_match_found")
        entity_id = str(payload.get("entity_id") or "unknown")
        dedupe_tag = str(payload.get("dedupe_tag") or "default")
        data = dict(payload.get("payload") or {})
        return await n8n_service.dispatch_event(
            event_type=event_type,
            entity_id=entity_id,
            payload=data,
            dedupe_tag=dedupe_tag,
            settings=self.settings,
        )
