"""API route registration."""

from fastapi import APIRouter

from backend.routes.admin import router as admin_router
from backend.routes.auth import router as auth_router
from backend.routes.health import router as health_router
from backend.routes.items import router as items_router
from backend.routes.uploads import router as uploads_router

api_router = APIRouter()
api_router.include_router(health_router, tags=["Health"])
api_router.include_router(auth_router, tags=["Authentication"])
api_router.include_router(uploads_router, tags=["Secure Uploads"])
api_router.include_router(items_router, tags=["Protected Workflows"])
api_router.include_router(admin_router, tags=["Admin & Security"])
