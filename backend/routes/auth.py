"""Firebase Authentication and session management routes."""

from fastapi import APIRouter, Depends, Request, Response

from backend.auth import AuthenticatedUser, get_current_user
from backend.config import Settings, get_settings
from backend.models.auth import (
    AuthSessionResponse,
    AuthUserSummary,
    GenericMessageResponse,
    GoogleSignInRequest,
    LoginRequest,
    PasswordResetRequest,
    RegisterRequest,
    VerifyEmailRequest,
)
from backend.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    get_client_ip,
    rate_limit_dependency,
)
from backend.services.auth_service import auth_service

router = APIRouter(prefix="/auth")
auth_rate_limit = Depends(rate_limit_dependency(scope="auth"))


def _set_session_cookies(
    response: Response,
    *,
    id_token: str,
    csrf_token: str,
    max_age: int,
    remember_me: bool = True,
    settings: Settings,
) -> None:
    secure_flag = settings.cookie_secure or settings.is_https_enforced
    effective_max_age = max_age if remember_me else None
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=id_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        max_age=effective_max_age,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=secure_flag,
        samesite="lax",
        max_age=effective_max_age,
        path="/",
    )


@router.get("/firebase-config", summary="Public Firebase Web SDK client configuration")
async def get_firebase_client_config(settings: Settings = Depends(get_settings)) -> dict[str, object]:
    """Return non-secret Firebase Web client keys when configured."""
    configured = bool(
        settings.firebase_web_api_key.strip()
        and settings.firebase_auth_domain.strip()
        and settings.firebase_project_id.strip()
    )
    if not configured:
        return {"configured": False}
    return {
        "configured": True,
        "apiKey": settings.firebase_web_api_key,
        "authDomain": settings.firebase_auth_domain,
        "projectId": settings.firebase_project_id,
        "storageBucket": settings.firebase_storage_bucket,
    }


@router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=201,
    dependencies=[auth_rate_limit],
    summary="Register a new student or finder user via Firebase Authentication",
)
async def register(
    payload: RegisterRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    return await auth_service.register_user(
        payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    dependencies=[auth_rate_limit],
    summary="Authenticate with email and password via Firebase Auth",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    session = await auth_service.login_with_password(
        payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )
    if payload.use_cookie_session and session.id_token and session.csrf_token:
        _set_session_cookies(
            response,
            id_token=session.id_token,
            csrf_token=session.csrf_token,
            max_age=session.expires_in or 3600,
            remember_me=payload.remember_me,
            settings=settings,
        )
    return session


@router.post(
    "/google",
    response_model=AuthSessionResponse,
    dependencies=[auth_rate_limit],
    summary="Verify Google Sign-In Firebase ID token",
)
async def google_sign_in(
    payload: GoogleSignInRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    session = await auth_service.login_with_google(
        payload,
        ip_address=get_client_ip(request),
    )
    if payload.use_cookie_session and session.id_token and session.csrf_token:
        _set_session_cookies(
            response,
            id_token=session.id_token,
            csrf_token=session.csrf_token,
            max_age=3600,
            remember_me=payload.remember_me,
            settings=settings,
        )
    return session


@router.post(
    "/verify-email",
    response_model=GenericMessageResponse,
    dependencies=[auth_rate_limit],
    summary="Issue email verification instructions for the authenticated user",
)
async def send_email_verification(
    payload: VerifyEmailRequest,
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> GenericMessageResponse:
    effective_id_token = payload.id_token or request.cookies.get(SESSION_COOKIE_NAME)
    return await auth_service.send_verification_email(
        user,
        id_token=effective_id_token,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/password-reset",
    response_model=GenericMessageResponse,
    dependencies=[auth_rate_limit],
    summary="Trigger Firebase password reset email",
)
async def password_reset(
    payload: PasswordResetRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> GenericMessageResponse:
    return await auth_service.request_password_reset(
        payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/logout",
    response_model=GenericMessageResponse,
    summary="Revoke Firebase refresh tokens and clear session cookies",
)
async def logout(
    request: Request,
    response: Response,
    user: AuthenticatedUser = Depends(get_current_user),
) -> GenericMessageResponse:
    result = await auth_service.logout_and_revoke(
        user,
        ip_address=get_client_ip(request),
    )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return result


@router.get(
    "/me",
    response_model=AuthUserSummary,
    summary="Return verified identity and role for the active token",
)
async def get_me(user: AuthenticatedUser = Depends(get_current_user)) -> AuthUserSummary:
    return AuthUserSummary(
        uid=user.uid,
        email=user.email,
        display_name=user.claims.get("name"),
        role=user.role,
        email_verified=user.email_verified,
    )
