"""Application configuration loaded from environment variables and `.env`."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Central typed settings for FindIt.AI."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application metadata & server
    app_name: str = Field(default="FindIt.AI")
    app_version: str = Field(default="0.1.0")
    app_env: Literal["development", "staging", "production", "test"] = Field(
        default="development"
    )
    debug: bool = Field(default=True)
    api_v1_prefix: str = Field(default="/api/v1")
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)

    # Transport, CORS & Session Security
    cors_origins: str = Field(
        default="http://127.0.0.1:8000,http://localhost:8000"
    )
    force_https: bool = Field(default=False)
    cookie_secure: bool = Field(default=False)
    require_email_verification: bool = Field(default=True)

    # Rate limiting & request size limits
    max_request_size_mb: int = Field(default=6, ge=1, le=50)
    rate_limit_requests: int = Field(default=120, ge=1, le=10000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    auth_rate_limit_requests: int = Field(default=10, ge=1, le=1000)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    max_verification_attempts: int = Field(default=5, ge=1, le=20)
    failed_login_alert_threshold: int = Field(default=5, ge=2, le=50)

    # Firebase configuration
    firebase_project_id: str = Field(default="")
    firebase_credentials_path: str = Field(default="")
    firebase_storage_bucket: str = Field(default="")
    firebase_web_api_key: str = Field(default="")
    firebase_auth_domain: str = Field(default="")
    firestore_emulator_host: str = Field(default="")
    firebase_auth_emulator_host: str = Field(default="")
    firebase_storage_emulator_host: str = Field(default="")

    # Google AI & Cloud Platform services
    gemini_api_key: str = Field(default="")
    gemini_model: str = Field(default="gemini-2.5-flash")
    google_application_credentials: str = Field(default="")
    google_maps_api_key: str = Field(default="")
    google_maps_browser_key: str = Field(default="")
    maps_default_lat: float = Field(default=12.9716, ge=-90.0, le=90.0)
    maps_default_lng: float = Field(default=77.5946, ge=-180.0, le=180.0)
    maps_approximate_precision_decimals: int = Field(default=2, ge=1, le=4)

    # n8n automation
    n8n_webhook_url: str = Field(default="")
    n8n_api_key: str = Field(default="")
    n8n_timeout_seconds: float = Field(default=5.0, ge=1.0, le=20.0)
    n8n_max_retries: int = Field(default=2, ge=0, le=5)

    # Stage 5: AI Smart Matching Engine configuration
    matching_algorithm_version: str = Field(default="stage5-v1.0")
    matching_candidate_limit: int = Field(default=25, ge=1, le=100)
    matching_min_score: float = Field(default=0.25, ge=0.0, le=1.0)
    matching_gemini_timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    matching_weight_text: float = Field(default=0.40, ge=0.0, le=1.0)
    matching_weight_category: float = Field(default=0.20, ge=0.0, le=1.0)
    matching_weight_location: float = Field(default=0.15, ge=0.0, le=1.0)
    matching_weight_date: float = Field(default=0.10, ge=0.0, le=1.0)
    matching_weight_image: float = Field(default=0.15, ge=0.0, le=1.0)

    # Stage 6: FraudShield configurable thresholds
    fraud_risk_needs_review_threshold: int = Field(default=30, ge=1, le=100)
    fraud_risk_high_threshold: int = Field(default=60, ge=1, le=100)
    fraud_claim_velocity_limit: int = Field(default=3, ge=2, le=50)
    fraud_report_velocity_limit: int = Field(default=4, ge=2, le=50)
    fraud_evidence_edit_limit: int = Field(default=3, ge=2, le=20)
    fraud_unauthorized_access_threshold: int = Field(default=2, ge=1, le=20)

    # Upload & Malware Scanning Constraints
    max_upload_size_mb: int = Field(default=5, ge=1, le=25)
    allowed_upload_extensions: str = Field(default="jpg,jpeg,png,webp")
    clamav_host: str = Field(default="")
    clamav_port: int = Field(default=3310, ge=1, le=65535)

    @field_validator("api_v1_prefix")
    @classmethod
    def normalize_prefix(cls, value: str) -> str:
        """Ensure API prefix starts with `/` and has no trailing slash."""
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        return cleaned.rstrip("/") or "/api/v1"

    @property
    def cors_origin_list(self) -> list[str]:
        """Return parsed list of strictly configured CORS origins (never wildcard)."""
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip() and origin.strip() != "*"
        ]

    @property
    def allowed_extensions_set(self) -> set[str]:
        """Return normalized lowercase upload extensions."""
        return {
            ext.strip().lower().lstrip(".")
            for ext in self.allowed_upload_extensions.split(",")
            if ext.strip()
        }

    @property
    def max_upload_size_bytes(self) -> int:
        """Maximum allowed image upload payload size in bytes."""
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def max_request_size_bytes(self) -> int:
        """Maximum allowed HTTP request body size in bytes."""
        return self.max_request_size_mb * 1024 * 1024

    @property
    def is_https_enforced(self) -> bool:
        """True when HTTPS redirects and HSTS headers should be enforced."""
        return self.force_https or self.app_env == "production"

    def resolved_firebase_credentials_path(self) -> Path | None:
        """Resolve configured Firebase service account path if provided."""
        raw = self.firebase_credentials_path.strip()
        if not raw:
            return None
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = PROJECT_ROOT / candidate
        return candidate

    def get_integration_status(self) -> dict[str, bool]:
        """Report which external integrations have credentials configured (without exposing secrets)."""
        cred_path = self.resolved_firebase_credentials_path()
        firebase_creds_exist = bool(cred_path and cred_path.is_file())
        emulator_configured = bool(self.firestore_emulator_host.strip() and self.firebase_project_id.strip())
        return {
            "firebase_admin_configured": bool((self.firebase_project_id and firebase_creds_exist) or emulator_configured),
            "firebase_storage_configured": bool(self.firebase_storage_bucket),
            "gemini_configured": bool(self.gemini_api_key.strip()),
            "vision_configured": bool(self.google_application_credentials.strip() or firebase_creds_exist),
            "maps_configured": bool(self.google_maps_api_key.strip() or self.google_maps_browser_key.strip()),
            "maps_server_geocoding_configured": bool(self.google_maps_api_key.strip()),
            "n8n_configured": bool(self.n8n_webhook_url.strip()),
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
