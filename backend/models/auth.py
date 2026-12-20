"""Strict Pydantic schemas for Firebase Authentication and RBAC."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from backend.auth import UserRole
from backend.security import sanitize_text_input


class StrictModel(BaseModel):
    """Base schema rejecting unknown fields to prevent mass-assignment attacks."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterRequest(StrictModel):
    """Public user registration payload (self-assignment of admin is forbidden)."""

    display_name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: Literal["student", "finder"] = Field(default="student")

    @field_validator("display_name")
    @classmethod
    def sanitize_name(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="display_name", allow_newlines=False)


class LoginRequest(StrictModel):
    """Email and password login payload forwarded to Firebase Auth."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    use_cookie_session: bool = Field(default=False)
    remember_me: bool = Field(default=True)


class GoogleSignInRequest(StrictModel):
    """Google Sign-In Firebase ID token verification payload."""

    id_token: str = Field(min_length=20, max_length=8192)
    preferred_role: Literal["student", "finder"] = Field(default="student")
    use_cookie_session: bool = Field(default=False)
    remember_me: bool = Field(default=True)


class PasswordResetRequest(StrictModel):
    """Password reset request payload."""

    email: EmailStr


class VerifyEmailRequest(StrictModel):
    """Optional ID token payload when requesting an email verification dispatch."""

    id_token: str | None = Field(default=None, min_length=20, max_length=8192)


class AuthUserSummary(BaseModel):
    """Privacy-minimized authenticated user summary."""

    uid: str
    email: str | None = None
    display_name: str | None = None
    role: UserRole
    email_verified: bool
    created_at: datetime | None = None


class AuthSessionResponse(BaseModel):
    """Response returned after verified Firebase login or registration."""

    status: str
    user: AuthUserSummary
    id_token: str | None = None
    expires_in: int | None = None
    csrf_token: str | None = None
    email_verification_sent: bool = False


class GenericMessageResponse(BaseModel):
    """Safe, non-enumerating status message response."""

    status: str
    message: str


class AdminRoleUpdateRequest(StrictModel):
    """Admin-only RBAC role assignment payload."""

    role: UserRole
    reason: str = Field(min_length=3, max_length=300)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="reason", allow_newlines=False)
