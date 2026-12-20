"""FastAPI application entrypoint for FindIt.AI."""

from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from backend.config import Settings, get_settings
from backend.errors import register_exception_handlers
from backend.firebase import firebase_manager
from backend.models.common import HealthResponse
from backend.routes import api_router
from backend.security import configure_security
from backend.services.health_service import get_health_status

logger = logging.getLogger("findit.backend")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize configured platform services on startup."""
    settings = get_settings()
    logging.basicConfig(
        level=logging.DEBUG if settings.debug else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    fb_status = firebase_manager.initialize()
    logger.info(
        "Starting %s v%s (env=%s, firebase_initialized=%s)",
        settings.app_name,
        settings.app_version,
        settings.app_env,
        fb_status.initialized,
    )
    yield
    from backend.services.matching_service import matching_service

    matching_service.reset_background_slots()
    logger.info("Shutting down %s.", settings.app_name)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description="FindIt.AI — AI Powered Lost & Found and Ownership Verification Platform",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: resolved_settings

    configure_security(app, resolved_settings)
    register_exception_handlers(app)

    # Versioned REST API
    app.include_router(api_router, prefix=resolved_settings.api_v1_prefix)

    # Root-level health endpoint alias for load balancers and quick checks
    @app.get("/health", response_model=HealthResponse, tags=["Health"])
    async def root_health() -> HealthResponse:
        return get_health_status(
            settings=resolved_settings,
            firebase_manager=firebase_manager,
        )

    # Serve the static HTML5/CSS3/JS frontend on the same origin when present
    if FRONTEND_DIR.is_dir():
        app.mount(
            "/",
            StaticFiles(directory=str(FRONTEND_DIR), html=True),
            name="frontend",
        )

    return app


app = create_app()
