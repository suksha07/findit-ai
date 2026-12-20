"""Health and readiness inspection service."""

from datetime import datetime, timezone
import platform

from backend.config import Settings
from backend.firebase import FirebaseManager
from backend.models.common import HealthResponse, IntegrationStatus


def get_health_status(
    settings: Settings,
    firebase_manager: FirebaseManager,
) -> HealthResponse:
    """Compute real application and integration configuration status."""
    raw_integrations = settings.get_integration_status()
    fb_status = firebase_manager.status()

    notes: list[str] = []
    if not fb_status.configured:
        notes.append(
            "Firebase Admin credentials are not yet configured in .env; Firestore/Auth/Storage routes remain inactive until configured."
        )
    elif not fb_status.initialized and fb_status.error:
        notes.append(fb_status.error)

    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp_utc=datetime.now(timezone.utc),
        python_version=platform.python_version(),
        integrations=IntegrationStatus(
            firebase_admin_configured=raw_integrations["firebase_admin_configured"],
            firebase_initialized=fb_status.initialized,
            firebase_storage_configured=raw_integrations["firebase_storage_configured"],
            gemini_configured=raw_integrations["gemini_configured"],
            vision_configured=raw_integrations["vision_configured"],
            maps_configured=raw_integrations["maps_configured"],
            n8n_configured=raw_integrations["n8n_configured"],
        ),
        notes=notes,
    )
