"""Firebase Admin SDK initialization and client management."""

from dataclasses import dataclass
import logging
import os
from typing import Any

import firebase_admin
from firebase_admin import auth as firebase_auth
from firebase_admin import credentials, firestore, storage

from backend.config import Settings, get_settings
from backend.errors import ConfigurationError, ExternalServiceError

logger = logging.getLogger(__name__)


@dataclass
class FirebaseStatus:
    """Current initialization state of the Firebase Admin SDK."""

    configured: bool
    initialized: bool
    project_id: str | None
    storage_bucket: str | None
    emulator_mode: bool = False
    error: str | None = None


class FirebaseManager:
    """Manages Firebase Admin SDK lifecycle with service-account or Emulator Suite support."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._app: firebase_admin.App | None = None
        self._last_error: str | None = None

    def _configure_emulator_env(self) -> bool:
        """Apply emulator host environment variables if configured for local development."""
        emulator_active = False
        if self._settings.firestore_emulator_host.strip():
            os.environ["FIRESTORE_EMULATOR_HOST"] = self._settings.firestore_emulator_host.strip()
            emulator_active = True
        if self._settings.firebase_auth_emulator_host.strip():
            os.environ["FIREBASE_AUTH_EMULATOR_HOST"] = self._settings.firebase_auth_emulator_host.strip()
            emulator_active = True
        if self._settings.firebase_storage_emulator_host.strip():
            os.environ["STORAGE_EMULATOR_HOST"] = self._settings.firebase_storage_emulator_host.strip()
            emulator_active = True
        return emulator_active

    def initialize(self) -> FirebaseStatus:
        """Initialize Firebase Admin if valid credentials or Emulator Suite settings are configured."""
        if self._app is not None:
            return self.status()

        try:
            self._app = firebase_admin.get_app()
            self._last_error = None
            return self.status()
        except ValueError:
            pass

        emulator_active = self._configure_emulator_env()
        cred_path = self._settings.resolved_firebase_credentials_path()

        if cred_path is not None and not cred_path.is_file():
            self._last_error = f"Firebase credentials file not found at: {cred_path}"
            logger.warning(self._last_error)
            return self.status()

        if cred_path is None and not emulator_active:
            self._last_error = "FIREBASE_CREDENTIALS_PATH is not configured."
            return self.status()

        if emulator_active and not self._settings.firebase_project_id.strip():
            self._last_error = "FIREBASE_PROJECT_ID is required when using Firebase Emulator Suite."
            return self.status()

        try:
            options: dict[str, Any] = {}
            if self._settings.firebase_project_id:
                options["projectId"] = self._settings.firebase_project_id
            if self._settings.firebase_storage_bucket:
                options["storageBucket"] = self._settings.firebase_storage_bucket

            if cred_path is not None:
                cred = credentials.Certificate(str(cred_path))
                self._app = firebase_admin.initialize_app(cred, options=options or None)
            else:
                # Emulator Suite mode with explicit projectId
                self._app = firebase_admin.initialize_app(options=options)

            self._last_error = None
            logger.info("Firebase Admin SDK initialized (emulator_mode=%s).", emulator_active)
        except Exception as exc:  # pragma: no cover - depends on external credential/emulator state
            self._last_error = f"Failed to initialize Firebase Admin SDK: {exc}"
            logger.error(self._last_error)

        return self.status()

    def status(self) -> FirebaseStatus:
        """Return current Firebase configuration and initialization status."""
        cred_path = self._settings.resolved_firebase_credentials_path()
        emulator_active = bool(
            self._settings.firestore_emulator_host.strip() and self._settings.firebase_project_id.strip()
        )
        configured = bool((cred_path and cred_path.is_file()) or emulator_active)
        return FirebaseStatus(
            configured=configured,
            initialized=self._app is not None,
            project_id=self._settings.firebase_project_id or None,
            storage_bucket=self._settings.firebase_storage_bucket or None,
            emulator_mode=emulator_active,
            error=self._last_error,
        )

    def require_app(self) -> firebase_admin.App:
        """Return initialized Firebase app or raise ConfigurationError."""
        if self._app is None:
            self.initialize()
        if self._app is None:
            raise ConfigurationError(
                "Firebase Admin SDK is not initialized. Configure FIREBASE_CREDENTIALS_PATH or FIRESTORE_EMULATOR_HOST in .env.",
                details={"reason": self._last_error},
            )
        return self._app

    def get_firestore(self) -> Any:
        """Return a Cloud Firestore client bound to the initialized Firebase app."""
        app = self.require_app()
        try:
            return firestore.client(app=app)
        except Exception as exc:
            raise ExternalServiceError("Firestore", f"Failed to acquire Firestore client: {exc}") from exc

    def get_auth(self) -> Any:
        """Return the Firebase Auth module after ensuring the app is initialized."""
        self.require_app()
        return firebase_auth

    def get_storage_bucket(self) -> Any:
        """Return the configured Firebase Storage bucket."""
        app = self.require_app()
        if not self._settings.firebase_storage_bucket:
            raise ConfigurationError("FIREBASE_STORAGE_BUCKET is not configured.")
        return storage.bucket(name=self._settings.firebase_storage_bucket, app=app)


firebase_manager = FirebaseManager()
