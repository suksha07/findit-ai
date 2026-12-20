"""Stage 8 final security audit tests: background slot release, constant-time HMAC, and secret isolation."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import BackgroundTasks
import pytest

from backend.config import Settings
from backend.services.matching_service import matching_service
import backend.services.matching_service as matching_mod
from backend.services.n8n_service import sign_webhook_payload, verify_webhook_signature
from tests.test_verification_fraud_stage6 import stage6_env  # noqa: F401


@pytest.mark.asyncio
async def test_stage8_background_matching_slots_released_on_success_failure_cancellation_and_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    matching_service.reset_background_slots()
    assert matching_mod._pending_match_tasks == 0

    # 1. Success releases slot
    tasks = BackgroundTasks()
    assert matching_service.schedule_background_match(tasks, report_type="lost", report_data={"report_id": "LST-1"})
    assert matching_mod._pending_match_tasks == 1
    await matching_service.generate_matches_for_report_background(
        report_type="lost",
        report_data={"report_id": "LST-1", "visibility": "private", "status": "active"},
        _reserved_slot=True,
    )
    assert matching_mod._pending_match_tasks == 0

    # 2. Exception releases slot
    async def _boom(**kwargs):
        raise RuntimeError("simulated matching crash")

    monkeypatch.setattr(matching_service, "generate_matches_for_report", _boom)
    assert matching_service.schedule_background_match(tasks, report_type="lost", report_data={"report_id": "LST-2"})
    assert matching_mod._pending_match_tasks == 1
    res = await matching_service.generate_matches_for_report_background(
        report_type="lost",
        report_data={"report_id": "LST-2"},
        _reserved_slot=True,
    )
    assert res == []
    assert matching_mod._pending_match_tasks == 0

    # 3. Cancellation releases slot
    async def _hang(**kwargs):
        await asyncio.sleep(10)
        return []

    monkeypatch.setattr(matching_service, "generate_matches_for_report", _hang)
    assert matching_service.schedule_background_match(tasks, report_type="lost", report_data={"report_id": "LST-3"})
    assert matching_mod._pending_match_tasks == 1
    task = asyncio.create_task(
        matching_service.generate_matches_for_report_background(
            report_type="lost",
            report_data={"report_id": "LST-3"},
            _reserved_slot=True,
        )
    )
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert matching_mod._pending_match_tasks == 0

    # 4. Shutdown reset clears any residual slots
    with matching_mod._pending_match_lock:
        matching_mod._pending_match_tasks = 5
    matching_service.reset_background_slots()
    assert matching_mod._pending_match_tasks == 0


def test_stage8_n8n_constant_time_hmac_verification() -> None:
    secret = "stage8-webhook-secret"
    body = b'{"event_id":"EVT-1","event_type":"claim_submitted"}'
    sig = sign_webhook_payload(body, secret)

    assert verify_webhook_signature(body, secret, sig) is True
    assert verify_webhook_signature(body + b" ", secret, sig) is False
    assert verify_webhook_signature(body, "wrong-secret", sig) is False
    assert verify_webhook_signature(body, secret, "") is False


def test_stage8_no_server_secrets_in_frontend_or_status_endpoints(stage6_env) -> None:
    client, _ = stage6_env
    frontend_dir = Path("frontend")
    forbidden_tokens = ("GOOGLE_MAPS_API_KEY", "GEMINI_API_KEY", "N8N_API_KEY", "FIREBASE_CREDENTIALS_PATH")
    for path in list(frontend_dir.glob("*.html")) + list((frontend_dir / "js").glob("*.js")):
        content = path.read_text(encoding="utf-8")
        for token in forbidden_tokens:
            assert token not in content, f"Server secret name {token} found in {path}"

    res = client.get("/api/v1/items/services-status", headers={"Authorization": "Bearer student-token"})
    assert res.status_code == 200
    body = res.text
    assert "gemini_api_key" not in body
    assert "n8n_api_key" not in body
    assert "google_maps_api_key" not in body
