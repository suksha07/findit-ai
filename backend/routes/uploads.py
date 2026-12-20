"""Secure image upload and permission-gated private image retrieval routes."""

from typing import Literal

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile

from backend.auth import AuthenticatedUser, UserRole, get_current_user, require_roles, require_verified_email
from backend.config import Settings, get_settings
from backend.errors import PayloadTooLargeError
from backend.models.items import ImageUploadResponse
from backend.security import get_client_ip, rate_limit_dependency
from backend.services.storage_service import storage_service

router = APIRouter(prefix="/uploads")
upload_rate_limit = Depends(rate_limit_dependency(scope="uploads", limit=20, window_seconds=60))


@router.post(
    "/image",
    response_model=ImageUploadResponse,
    status_code=201,
    dependencies=[upload_rate_limit],
    summary="Upload a validated JPEG, PNG, or WEBP image (max 5 MB) to private Firebase Storage",
)
async def upload_image(
    request: Request,
    file: UploadFile = File(...),
    item_scope: Literal["lost", "found", "claim_evidence"] = Form(default="lost"),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> ImageUploadResponse:
    content = await file.read(settings.max_upload_size_bytes + 1)
    if len(content) > settings.max_upload_size_bytes:
        raise PayloadTooLargeError(
            f"Image exceeds maximum allowed size of {settings.max_upload_size_mb} MB."
        )

    return storage_service.upload_item_image(
        user=user,
        filename=file.filename or "",
        declared_content_type=file.content_type,
        content=content,
        item_scope=item_scope,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.get(
    "/{image_id}",
    summary="Obtain a short-lived signed URL for a private image after RBAC & ownership check",
)
async def get_private_image_url(
    image_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, str]:
    return storage_service.get_signed_access_url(
        user=user,
        image_id=image_id,
        ip_address=get_client_ip(request),
    )
