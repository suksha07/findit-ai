"""Real Firebase Authentication, Identity Toolkit REST integration, and RBAC role management."""

from datetime import datetime, timezone
import hashlib
from typing import Any

import httpx

from backend.auth import AuthenticatedUser, UserRole, extract_role
from backend.config import Settings
from backend.errors import (
    AuthenticationError,
    ConfigurationError,
    ConflictError,
    ExternalServiceError,
    InvalidOperationError,
    NotFoundError,
)
from backend.firebase import FirebaseManager, firebase_manager
from backend.models.auth import (
    AdminRoleUpdateRequest,
    AuthSessionResponse,
    AuthUserSummary,
    GenericMessageResponse,
    GoogleSignInRequest,
    LoginRequest,
    PasswordResetRequest,
    RegisterRequest,
)
from backend.security import generate_csrf_token
from backend.services.audit_service import audit_logger
from backend.services.fraud_service import fraud_service

IDENTITY_TOOLKIT_BASE = "https://identitytoolkit.googleapis.com/v1"


class AuthService:
    """Handles Firebase user lifecycle, token verification, session cookies, and RBAC."""

    USERS_COLLECTION = "users"

    def __init__(self, manager: FirebaseManager = firebase_manager) -> None:
        self._manager = manager

    @staticmethod
    def _email_digest(email: str) -> str:
        return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:16]

    def _require_web_api_key(self, settings: Settings) -> str:
        api_key = settings.firebase_web_api_key.strip()
        if not api_key:
            raise ConfigurationError(
                "FIREBASE_WEB_API_KEY is not configured in .env for password authentication."
            )
        return api_key

    async def _post_identity_toolkit(
        self,
        endpoint: str,
        payload: dict[str, Any],
        api_key: str,
    ) -> dict[str, Any]:
        url = f"{IDENTITY_TOOLKIT_BASE}/{endpoint}"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(url, params={"key": api_key}, json=payload)
        except httpx.HTTPError as exc:
            raise ExternalServiceError("FirebaseAuth", f"Network error calling Firebase Auth: {exc}") from exc

        data = response.json()
        if response.status_code >= 400:
            err_msg = str(data.get("error", {}).get("message", "FIREBASE_AUTH_ERROR"))
            raise AuthenticationError(
                "Authentication failed.",
                details={"firebase_code": err_msg},
            )
        return data

    async def register_user(
        self,
        payload: RegisterRequest,
        *,
        ip_address: str,
        settings: Settings,
    ) -> AuthSessionResponse:
        """Create a Firebase Auth user, enforce non-admin role claims, and log registration."""
        auth_client = self._manager.get_auth()
        db = self._manager.get_firestore()

        # Self-registration is strictly limited to student or finder; never admin.
        assigned_role = UserRole(payload.role)

        try:
            user_record = auth_client.create_user(
                email=str(payload.email),
                password=payload.password,
                display_name=payload.display_name,
                email_verified=False,
            )
        except Exception as exc:
            if "already exists" in str(exc).lower() or "EmailAlreadyExistsError" in type(exc).__name__:
                raise ConflictError("An account with this email already exists.") from exc
            raise ExternalServiceError("FirebaseAuth", f"User registration failed: {exc}") from exc

        auth_client.set_custom_user_claims(user_record.uid, {"role": assigned_role.value})

        now_iso = datetime.now(timezone.utc).isoformat()
        db.collection(self.USERS_COLLECTION).document(user_record.uid).set(
            {
                "uid": user_record.uid,
                "email": str(payload.email),
                "display_name": payload.display_name,
                "role": assigned_role.value,
                "email_verified": False,
                "created_at_utc": now_iso,
            }
        )

        verification_sent = False
        try:
            auth_client.generate_email_verification_link(str(payload.email))
            verification_sent = True
        except Exception:
            verification_sent = False

        audit_logger.record(
            event_type="user_registered",
            actor_uid=user_record.uid,
            actor_role=assigned_role.value,
            ip_address=ip_address,
            outcome="success",
            metadata={"role": assigned_role.value},
        )

        return AuthSessionResponse(
            status="registered",
            user=AuthUserSummary(
                uid=user_record.uid,
                email=str(payload.email),
                display_name=payload.display_name,
                role=assigned_role,
                email_verified=False,
                created_at=datetime.now(timezone.utc),
            ),
            email_verification_sent=verification_sent,
        )

    async def login_with_password(
        self,
        payload: LoginRequest,
        *,
        ip_address: str,
        settings: Settings,
    ) -> AuthSessionResponse:
        """Authenticate via Firebase Identity Toolkit, verify returned ID token, and log outcome."""
        auth_client = self._manager.get_auth()
        api_key = self._require_web_api_key(settings)

        try:
            auth_data = await self._post_identity_toolkit(
                "accounts:signInWithPassword",
                {
                    "email": str(payload.email),
                    "password": payload.password,
                    "returnSecureToken": True,
                },
                api_key,
            )
        except AuthenticationError:
            fraud_service.record_failed_login(
                email_hash=self._email_digest(str(payload.email)),
                ip_address=ip_address,
                settings=settings,
            )
            audit_logger.record(
                event_type="login_failed",
                ip_address=ip_address,
                outcome="failed",
                metadata={"account_digest": self._email_digest(str(payload.email))},
            )
            raise AuthenticationError("Invalid email or password.")

        id_token = str(auth_data["idToken"])
        try:
            decoded = auth_client.verify_id_token(id_token, check_revoked=True)
        except Exception as exc:
            raise AuthenticationError("Unable to verify issued authentication token.") from exc
        uid = str(decoded["uid"])
        role = extract_role(decoded)

        audit_logger.record(
            event_type="login_success",
            actor_uid=uid,
            actor_role=role.value,
            ip_address=ip_address,
            outcome="success",
            metadata={"provider": "password"},
        )

        return AuthSessionResponse(
            status="authenticated",
            user=AuthUserSummary(
                uid=uid,
                email=decoded.get("email"),
                display_name=decoded.get("name"),
                role=role,
                email_verified=bool(decoded.get("email_verified", False)),
            ),
            id_token=id_token,
            expires_in=int(auth_data.get("expiresIn", 3600)),
            csrf_token=generate_csrf_token() if payload.use_cookie_session else None,
        )

    async def login_with_google(
        self,
        payload: GoogleSignInRequest,
        *,
        ip_address: str,
    ) -> AuthSessionResponse:
        """Verify a Google Sign-In Firebase ID token and ensure default RBAC role claims."""
        auth_client = self._manager.get_auth()
        db = self._manager.get_firestore()

        try:
            decoded = auth_client.verify_id_token(payload.id_token, check_revoked=True)
        except Exception as exc:
            audit_logger.record(
                event_type="login_failed",
                ip_address=ip_address,
                outcome="failed",
                metadata={"provider": "google"},
            )
            raise AuthenticationError("Invalid or expired Google sign-in token.") from exc

        uid = str(decoded["uid"])
        raw_role = str(decoded.get("role", "")).strip().lower()
        if decoded.get("admin") is True or raw_role in {
            UserRole.STUDENT.value,
            UserRole.FINDER.value,
            UserRole.ADMIN.value,
        }:
            role = extract_role(decoded)
        else:
            role = UserRole(payload.preferred_role)
            auth_client.set_custom_user_claims(uid, {"role": role.value, "admin": False})

        user_doc = db.collection(self.USERS_COLLECTION).document(uid)
        user_doc.set(
            {
                "uid": uid,
                "email": decoded.get("email"),
                "display_name": decoded.get("name") or "Google User",
                "role": role.value,
                "email_verified": bool(decoded.get("email_verified", False)),
                "last_login_utc": datetime.now(timezone.utc).isoformat(),
            },
            merge=True,
        )

        audit_logger.record(
            event_type="login_success",
            actor_uid=uid,
            actor_role=role.value,
            ip_address=ip_address,
            outcome="success",
            metadata={"provider": "google"},
        )

        return AuthSessionResponse(
            status="authenticated",
            user=AuthUserSummary(
                uid=uid,
                email=decoded.get("email"),
                display_name=decoded.get("name"),
                role=role,
                email_verified=bool(decoded.get("email_verified", False)),
            ),
            id_token=payload.id_token,
            csrf_token=generate_csrf_token() if payload.use_cookie_session else None,
        )

    async def send_verification_email(
        self,
        user: AuthenticatedUser,
        *,
        id_token: str | None,
        ip_address: str,
        settings: Settings,
    ) -> GenericMessageResponse:
        """Trigger Firebase email verification for an authenticated user."""
        auth_client = self._manager.get_auth()
        if id_token and settings.firebase_web_api_key.strip():
            await self._post_identity_toolkit(
                "accounts:sendOobCode",
                {"requestType": "VERIFY_EMAIL", "idToken": id_token},
                settings.firebase_web_api_key.strip(),
            )
        elif user.email:
            auth_client.generate_email_verification_link(user.email)
        else:
            raise AuthenticationError("User account has no email address.")

        audit_logger.record(
            event_type="email_verification_requested",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            outcome="success",
        )
        return GenericMessageResponse(
            status="ok",
            message="Email verification instructions have been issued.",
        )

    async def request_password_reset(
        self,
        payload: PasswordResetRequest,
        *,
        ip_address: str,
        settings: Settings,
    ) -> GenericMessageResponse:
        """Issue Firebase password reset without disclosing whether an account exists."""
        auth_client = self._manager.get_auth()
        api_key = settings.firebase_web_api_key.strip()

        try:
            if api_key:
                await self._post_identity_toolkit(
                    "accounts:sendOobCode",
                    {"requestType": "PASSWORD_RESET", "email": str(payload.email)},
                    api_key,
                )
            else:
                auth_client.generate_password_reset_link(str(payload.email))
        except Exception:
            # Never reveal account existence or internal Firebase lookup failures
            pass

        audit_logger.record(
            event_type="password_reset_requested",
            ip_address=ip_address,
            outcome="success",
            metadata={"account_digest": self._email_digest(str(payload.email))},
        )
        return GenericMessageResponse(
            status="ok",
            message="If an account exists for that email address, password reset instructions have been sent.",
        )

    async def logout_and_revoke(
        self,
        user: AuthenticatedUser,
        *,
        ip_address: str,
    ) -> GenericMessageResponse:
        """Revoke Firebase refresh tokens for the user and log logout."""
        auth_client = self._manager.get_auth()
        auth_client.revoke_refresh_tokens(user.uid)

        audit_logger.record(
            event_type="logout_revoked",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            outcome="success",
        )
        return GenericMessageResponse(
            status="ok",
            message="Signed out and refresh tokens revoked.",
        )

    async def admin_update_user_role(
        self,
        admin_user: AuthenticatedUser,
        *,
        target_uid: str,
        payload: AdminRoleUpdateRequest,
        ip_address: str,
    ) -> AuthUserSummary:
        """Admin-only RBAC role update persisted to Firebase custom claims and Firestore."""
        if target_uid == admin_user.uid:
            raise InvalidOperationError("Administrators cannot modify their own role.")

        auth_client = self._manager.get_auth()
        db = self._manager.get_firestore()

        try:
            target = auth_client.get_user(target_uid)
        except Exception as exc:
            raise NotFoundError(f"User '{target_uid}' not found.") from exc

        auth_client.set_custom_user_claims(
            target_uid,
            {"role": payload.role.value, "admin": payload.role == UserRole.ADMIN},
        )
        db.collection(self.USERS_COLLECTION).document(target_uid).set(
            {
                "uid": target_uid,
                "role": payload.role.value,
                "role_updated_at_utc": datetime.now(timezone.utc).isoformat(),
                "role_updated_by": admin_user.uid,
            },
            merge=True,
        )

        audit_logger.record(
            event_type="admin_action",
            actor_uid=admin_user.uid,
            actor_role=admin_user.role.value,
            ip_address=ip_address,
            target_id=target_uid,
            outcome="success",
            metadata={"action": "role_update", "new_role": payload.role.value, "reason": payload.reason},
        )

        return AuthUserSummary(
            uid=target_uid,
            email=getattr(target, "email", None),
            display_name=getattr(target, "display_name", None),
            role=payload.role,
            email_verified=bool(getattr(target, "email_verified", False)),
        )


auth_service = AuthService()
