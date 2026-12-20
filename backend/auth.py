"""Firebase Authentication, token verification, session cookies, and RBAC dependencies."""

from dataclasses import dataclass
from enum import Enum
from typing import Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.config import Settings, get_settings
from backend.errors import AuthenticationError, AuthorizationError, ConfigurationError
from backend.firebase import firebase_manager
from backend.security import SESSION_COOKIE_NAME, verify_csrf_for_cookie_auth

bearer_scheme = HTTPBearer(auto_error=False)


class UserRole(str, Enum):
    """Supported FindIt.AI RBAC roles."""

    STUDENT = "student"
    FINDER = "finder"
    ADMIN = "admin"


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified user identity extracted from a Firebase ID token."""

    uid: str
    email: str | None
    email_verified: bool
    role: UserRole
    auth_source: str
    claims: dict[str, Any]


def extract_role(decoded_claims: dict[str, Any]) -> UserRole:
    """Resolve and validate role from verified Firebase custom claims."""
    if decoded_claims.get("admin") is True:
        return UserRole.ADMIN
    raw_role = str(decoded_claims.get("role", UserRole.STUDENT.value)).strip().lower()
    try:
        return UserRole(raw_role)
    except ValueError:
        return UserRole.STUDENT


_extract_role = extract_role


def _extract_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> tuple[str, str]:
    """Extract Firebase ID token from Authorization Bearer header or HttpOnly session cookie."""
    if credentials and credentials.credentials:
        return credentials.credentials, "bearer"

    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        verify_csrf_for_cookie_auth(request)
        return cookie_token, "cookie"

    raise AuthenticationError("Missing authentication token.")


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthenticatedUser:
    """Verify Firebase ID token signature, expiration, and revocation on the backend."""
    token, auth_source = _extract_token(request, credentials)

    try:
        auth_client = firebase_manager.get_auth()
    except ConfigurationError:
        raise

    try:
        decoded = auth_client.verify_id_token(token, check_revoked=True)
    except Exception as exc:
        err_name = type(exc).__name__
        if "Expired" in err_name or "expired" in str(exc).lower():
            raise AuthenticationError("Authentication token has expired.") from exc
        if "Revoked" in err_name or "revoked" in str(exc).lower():
            raise AuthenticationError("Session has been revoked. Please sign in again.") from exc
        raise AuthenticationError("Invalid authentication token.") from exc

    return AuthenticatedUser(
        uid=str(decoded["uid"]),
        email=decoded.get("email"),
        email_verified=bool(decoded.get("email_verified", False)),
        role=_extract_role(decoded),
        auth_source=auth_source,
        claims=decoded,
    )


async def require_verified_email(
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """Ensure the user's email address has been verified when enforced by config."""
    if settings.require_email_verification and not user.email_verified:
        raise AuthorizationError("Email verification is required before performing this action.")
    return user


def require_roles(*allowed_roles: UserRole):
    """FastAPI dependency factory enforcing backend RBAC permissions."""

    async def _check_role(
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        if user.role not in allowed_roles:
            raise AuthorizationError(
                f"Access denied for role '{user.role.value}'.",
                details={"required_roles": [r.value for r in allowed_roles]},
            )
        return user

    return _check_role


require_student_or_finder = require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)
require_finder = require_roles(UserRole.FINDER, UserRole.ADMIN)
require_admin = require_roles(UserRole.ADMIN)
