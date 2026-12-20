"""Stage 1 foundation tests for configuration, error handling, security, agents, and health API."""

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from ai_agents.fraud_agent import FraudDetectionAgent
from ai_agents.image_agent import ImageAnalysisAgent
from ai_agents.matching_agent import MatchingAgent
from ai_agents.notification_agent import NotificationAgent
from ai_agents.recovery_agent import RecoveryAgent
from ai_agents.verification_agent import VerificationAgent
from backend.config import Settings
from backend.errors import ConfigurationError, PayloadTooLargeError, ValidationError, register_exception_handlers
from backend.main import create_app
from backend.security import configure_security, sanitize_filename, validate_upload_metadata


def test_health_endpoint_v1_and_root() -> None:
    app = create_app(Settings(app_env="test"))
    with TestClient(app) as client:
        res_v1 = client.get("/api/v1/health")
        assert res_v1.status_code == 200
        data = res_v1.json()
        assert data["status"] == "ok"
        assert data["app_name"] == "FindIt.AI"
        assert data["environment"] == "test"
        assert "integrations" in data
        assert res_v1.headers.get("X-Content-Type-Options") == "nosniff"
        assert res_v1.headers.get("X-Frame-Options") == "DENY"
        assert res_v1.headers.get("X-Request-ID")

        res_root = client.get("/health")
        assert res_root.status_code == 200
        assert res_root.json()["status"] == "ok"


def test_frontend_static_index_served() -> None:
    app = create_app(Settings(app_env="test"))
    pages = [
        "/",
        "/index.html",
        "/login.html",
        "/register.html",
        "/dashboard.html",
        "/report-lost.html",
        "/report-found.html",
        "/matches.html",
        "/item-detail.html",
        "/verification.html",
        "/notifications.html",
        "/admin.html",
        "/css/styles.css",
        "/js/app.js",
        "/js/config.js",
        "/js/api.js",
        "/js/nav.js",
        "/js/ui.js",
        "/js/pages.js",
        "/assets/logo.svg",
    ]
    with TestClient(app) as client:
        for path in pages:
            res = client.get(path)
            assert res.status_code == 200, f"Expected 200 for {path}, got {res.status_code}"
        index_res = client.get("/")
        assert "FindIt.AI" in index_res.text


def test_structured_app_error_handler() -> None:
    settings = Settings(app_env="test")
    app = FastAPI()
    configure_security(app, settings)
    register_exception_handlers(app)

    @app.get("/api/v1/probe-config-error")
    async def trigger_error() -> None:
        raise ConfigurationError("Missing service credentials.", details={"service": "firebase"})

    with TestClient(app) as client:
        res = client.get("/api/v1/probe-config-error")
        assert res.status_code == 503
        body = res.json()
        assert body["error"]["code"] == "configuration_error"
        assert body["error"]["message"] == "Missing service credentials."
        assert body["error"]["details"] == {"service": "firebase"}
        assert body["error"]["request_id"]


def test_upload_validation_and_filename_sanitization() -> None:
    settings = Settings(app_env="test", max_upload_size_mb=1, allowed_upload_extensions="jpg,png")
    assert sanitize_filename("secret photo (1).png") == "secret_photo_1_.png"
    with pytest.raises(ValidationError):
        sanitize_filename("../../secret photo (1).png")
    assert validate_upload_metadata("item.jpg", 1024, settings) == "item.jpg"

    with pytest.raises(ValidationError):
        validate_upload_metadata("payload.exe", 1024, settings)

    with pytest.raises(ValidationError):
        validate_upload_metadata("empty.png", 0, settings)

    with pytest.raises(PayloadTooLargeError):
        validate_upload_metadata("huge.png", 2 * 1024 * 1024, settings)


def test_ai_agents_report_real_unconfigured_state() -> None:
    settings = Settings(
        app_env="test",
        gemini_api_key="",
        google_application_credentials="",
        firebase_credentials_path="",
        google_maps_api_key="",
        n8n_webhook_url="",
    )
    agents = [
        ImageAnalysisAgent(settings),
        MatchingAgent(settings),
        VerificationAgent(settings),
        FraudDetectionAgent(settings),
        NotificationAgent(settings),
        RecoveryAgent(settings),
    ]
    for agent in agents:
        status = agent.readiness()
        assert status.configured is False
        assert status.name
