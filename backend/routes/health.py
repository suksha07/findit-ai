"""Health-check API endpoints."""

from fastapi import APIRouter, Depends

from backend.config import Settings, get_settings
from backend.firebase import firebase_manager
from backend.models.common import HealthResponse
from backend.services.health_service import get_health_status

router = APIRouter()


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health check",
    description="Returns FastAPI service status and real integration configuration state.",
)
async def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return service health and external integration readiness."""
    return get_health_status(settings=settings, firebase_manager=firebase_manager)
