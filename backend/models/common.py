"""Shared API schema definitions."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class IntegrationStatus(BaseModel):
    """Configuration state of external platform services."""

    firebase_admin_configured: bool
    firebase_initialized: bool
    firebase_storage_configured: bool
    gemini_configured: bool
    vision_configured: bool
    maps_configured: bool
    n8n_configured: bool


class HealthResponse(BaseModel):
    """Health-check payload returned by `/api/v1/health`."""

    status: str = Field(default="ok")
    app_name: str
    version: str
    environment: str
    timestamp_utc: datetime
    python_version: str
    integrations: IntegrationStatus
    notes: list[str] = Field(default_factory=list)


class ErrorDetail(BaseModel):
    """Structured error object returned on API failures."""

    code: str
    message: str
    details: Any = None
    request_id: str | None = None


class ErrorResponse(BaseModel):
    """Envelope for API error responses."""

    error: ErrorDetail
