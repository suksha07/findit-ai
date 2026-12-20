"""[Unit + Mocked Firebase Integration Tests] Stage 6 Ownership Verification & FraudShield."""

from datetime import date, timedelta
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.config import Settings
from backend.main import create_app
from backend.models.claims import ClaimStatus, validate_claim_transition
from backend.security import rate_limiter
from backend.services.audit_service import audit_logger
from backend.services.auth_service import auth_service
from backend.services.claim_service import claim_service
from backend.services.fraud_detection_service import classify_risk_level, fraud_detection_service
from backend.services.fraud_service import fraud_service
from backend.services.matching_service import matching_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service
from backend.services.storage_service import storage_service
from backend.services.verification_service import verification_service
from tests.test_security_stage3 import VALID_JPEG, VALID_PNG, FakeFirebaseManager


# =============================================================================
# [Pure Unit Tests] Claim State Machine & FraudShield Risk Classification
# =============================================================================


def test_unit_claim_state_machine_transitions_and_risk_tiers() -> None:
    validate_claim_transition(ClaimStatus.PENDING, ClaimStatus.NEEDS_MORE_INFORMATION)
    validate_claim_transition(ClaimStatus.NEEDS_MORE_INFORMATION, ClaimStatus.UNDER_REVIEW)
    validate_claim_transition(ClaimStatus.UNDER_REVIEW, ClaimStatus.APPROVED)
    validate_claim_transition(ClaimStatus.PENDING, ClaimStatus.WITHDRAWN)

    with pytest.raises(Exception):
        validate_claim_transition(ClaimStatus.APPROVED, ClaimStatus.WITHDRAWN)
    with pytest.raises(Exception):
        validate_claim_transition(ClaimStatus.REJECTED, ClaimStatus.UNDER_REVIEW)
    with pytest.raises(Exception):
        validate_claim_transition(ClaimStatus.WITHDRAWN, ClaimStatus.APPROVED)

    settings = Settings(app_env="test", fraud_risk_needs_review_threshold=30, fraud_risk_high_threshold=60)
    assert classify_risk_level(10, settings) == "Low risk"
    assert classify_risk_level(35, settings) == "Needs review"
    assert classify_risk_level(75, settings) == "High risk"


# =============================================================================
# [Mocked Firebase Integration Tests] Stage 6 End-to-End Verification & FraudShield
# =============================================================================


@pytest.fixture()
def stage6_env(monkeypatch: pytest.MonkeyPatch):
    rate_limiter.reset()
    fraud_service.reset()

    fake_mgr = FakeFirebaseManager()
    fake_mgr.auth.tokens["student2-token"] = {
        "uid": "stu-2",
        "email": "student2@example.edu",
        "email_verified": True,
        "role": "student",
        "name": "Student Two",
    }

    monkeypatch.setattr("backend.auth.firebase_manager", fake_mgr)
    monkeypatch.setattr(auth_service, "_manager", fake_mgr)
    monkeypatch.setattr(storage_service, "_manager", fake_mgr)
    monkeypatch.setattr(workflow_service, "_manager", fake_mgr)
    monkeypatch.setattr(claim_service, "_custom_manager", fake_mgr)
    monkeypatch.setattr(verification_service, "_custom_manager", fake_mgr)
    monkeypatch.setattr(report_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(matching_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(audit_logger, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_service, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_detection_service, "_custom_manager", fake_mgr)

    settings = Settings(
        app_env="test",
        max_upload_size_mb=5,
        rate_limit_requests=400,
        auth_rate_limit_requests=30,
        fraud_claim_velocity_limit=3,
        fraud_report_velocity_limit=4,
        fraud_evidence_edit_limit=3,
        fraud_unauthorized_access_threshold=2,
    )
    app = create_app(settings)
    try:
        with TestClient(app) as client:
            yield client, fake_mgr
    finally:
        claim_service._custom_manager = None
        verification_service._custom_manager = None
        fraud_detection_service._custom_manager = None


def _create_report(client: TestClient, token: str, r_type: str = "found", **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "item_name": "Black Leather Wallet" if r_type == "found" else "Lost Leather Wallet",
        "category": "wallet_id",
        "description": "Slim black bifold wallet near north quad cafe.",
        "location": "North Quad Cafe",
        "event_date": "2026-12-09",
        "event_time": "10:00:00",
        "visibility": "public_summary",
        **overrides,
    }
    if r_type == "lost":
        payload.setdefault("private_traits", "University gym stamp inside")
    else:
        payload.setdefault("private_details", "Metro card ending 4412 inside slot")
    res = client.post(
        f"/api/v1/items/{r_type}",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_stage6_authorized_claim_info_request_evidence_and_approval(stage6_env) -> None:
    client, fake_mgr = stage6_env

    found = _create_report(client, "finder-token", "found")
    lost = _create_report(client, "student-token", "lost")

    # Upload private claim evidence photo (claim_evidence scope)
    up = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer student-token"},
        files={"file": ("receipt.png", VALID_PNG, "image/png")},
        data={"item_scope": "claim_evidence"},
    )
    assert up.status_code == 201
    ev_img_id = up.json()["image_id"]

    # 1. Authorized claim creation linking owned lost report + private evidence
    r_claim = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student-token"},
        json={
            "found_report_id": found["report_id"],
            "lost_report_id": lost["report_id"],
            "statement": "I dropped my black leather wallet near North Quad Cafe after breakfast.",
            "distinctive_characteristics": "Scratched brass corner clip",
            "purchase_details": "Gift from campus bookstore",
            "approximate_purchase_date": "2026-06-15",
            "private_identifying_details": "Contains green transit card",
            "evidence_image_id": ev_img_id,
        },
    )
    assert r_claim.status_code == 201
    claim_id = r_claim.json()["id"]
    assert r_claim.json()["status"] == "pending"
    assert r_claim.json()["fraud_risk"] is None  # Admin-only risk omitted for normal users
    assert "Metro card ending 4412" not in r_claim.text  # Found item secret answer never revealed

    # 2. Duplicate active claim rejected (409)
    r_dup = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student-token"},
        json={"found_report_id": found["report_id"], "statement": "Duplicate claim attempt on same item."},
    )
    assert r_dup.status_code == 409

    # 3. Private evidence authorization: claimant & finder allowed, stu-2 denied (403)
    assert client.get(f"/api/v1/claims/{claim_id}", headers={"Authorization": "Bearer student-token"}).status_code == 200
    assert client.get(f"/api/v1/claims/{claim_id}", headers={"Authorization": "Bearer finder-token"}).status_code == 200
    assert client.get(f"/api/v1/claims/{claim_id}", headers={"Authorization": "Bearer student2-token"}).status_code == 403

    assert (
        client.get(f"/api/v1/claims/{claim_id}/evidence-image", headers={"Authorization": "Bearer finder-token"}).status_code
        == 200
    )
    assert (
        client.get(f"/api/v1/claims/{claim_id}/evidence-image", headers={"Authorization": "Bearer student2-token"}).status_code
        == 403
    )

    # 4. Finder requests additional information -> status = needs_more_information
    r_req = client.post(
        f"/api/v1/claims/{claim_id}/request-information",
        headers={"Authorization": "Bearer finder-token"},
        json={"question": "Please confirm the last four digits on the transit card inside."},
    )
    assert r_req.status_code == 200
    assert r_req.json()["status"] == "needs_more_information"

    # 5. Claimant adds ownership evidence -> transitions to under_review
    r_ev = client.patch(
        f"/api/v1/claims/{claim_id}/evidence",
        headers={"Authorization": "Bearer student-token"},
        json={"additional_notes": "Transit card ends with 4412 and has a star sticker."},
    )
    assert r_ev.status_code == 200
    assert r_ev.json()["status"] == "under_review"

    # 6. Approval workflow + concurrent review protection (second review returns 409 ConflictError)
    r_app = client.post(
        f"/api/v1/claims/{claim_id}/review",
        headers={"Authorization": "Bearer finder-token"},
        json={"decision": "approve", "reason": "Transit card digits and sleeve wear match."},
    )
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "approved"
    # Report MUST remain active until explicit recovery workflow runs
    assert fake_mgr.db.collections["found_reports"][found["report_id"]]["status"] == "active"

    r_concurrent = client.post(
        f"/api/v1/claims/{claim_id}/review",
        headers={"Authorization": "Bearer admin-token"},
        json={"decision": "reject", "reason": "Concurrent double review should conflict."},
    )
    assert r_concurrent.status_code == 409

    # Audit log checks: created/updated/reviewed logged without leaking secret answers
    logs = list(fake_mgr.db.collections.get("security_activity_logs", {}).values())
    event_types = {entry.get("event_type") for entry in logs}
    assert {"claim_submitted", "claim_info_requested", "claim_evidence_updated", "claim_reviewed"}.issubset(event_types)


def test_stage6_unauthorized_claims_pii_guard_uploads_and_withdrawal(stage6_env) -> None:
    client, _ = stage6_env
    found = _create_report(client, "finder-token", "found")
    stu2_lost = _create_report(client, "student2-token", "lost")

    # Unauthenticated & unverified blocked
    assert client.post("/api/v1/claims", json={"found_report_id": found["report_id"], "statement": "Valid statement length"}).status_code == 401
    assert (
        client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer unverified-token"},
            json={"found_report_id": found["report_id"], "statement": "Unverified user claim attempt"},
        ).status_code
        == 403
    )

    # Claiming a lost report not owned by claimant -> 403
    r_stolen_lost = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student-token"},
        json={
            "found_report_id": found["report_id"],
            "lost_report_id": stu2_lost["report_id"],
            "statement": "Trying to link another student's lost report.",
        },
    )
    assert r_stolen_lost.status_code == 403

    # Disallowed sensitive PII (Aadhaar / PAN / bank account) & future purchase date rejected (422)
    assert (
        client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer student-token"},
            json={
                "found_report_id": found["report_id"],
                "statement": "My wallet contains my Aadhaar card number 1234.",
            },
        ).status_code
        == 422
    )
    future_day = (date.today() + timedelta(days=5)).isoformat()
    assert (
        client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer student-token"},
            json={
                "found_report_id": found["report_id"],
                "statement": "Claiming wallet with future purchase date.",
                "approximate_purchase_date": future_day,
            },
        ).status_code
        == 422
    )

    # Evidence upload file type & 5MB size limits
    assert (
        client.post(
            "/api/v1/uploads/image",
            headers={"Authorization": "Bearer student-token"},
            files={"file": ("spoof.png", b"PLAIN_TEXT_FAKE_PNG", "image/png")},
            data={"item_scope": "claim_evidence"},
        ).status_code
        == 422
    )
    oversized = VALID_JPEG + (b"\x00" * (5 * 1024 * 1024 + 128))
    assert (
        client.post(
            "/api/v1/uploads/image",
            headers={"Authorization": "Bearer student-token"},
            files={"file": ("huge.jpg", oversized, "image/jpeg")},
            data={"item_scope": "claim_evidence"},
        ).status_code
        == 413
    )

    # Claim withdrawal workflow + invalid transition after withdrawal
    r_claim = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student-token"},
        json={"found_report_id": found["report_id"], "statement": "Valid statement for withdrawal test."},
    )
    cid = r_claim.json()["id"]
    # Another user cannot withdraw someone else's claim (403)
    assert client.post(f"/api/v1/claims/{cid}/withdraw", headers={"Authorization": "Bearer student2-token"}).status_code == 403

    r_wd = client.post(
        f"/api/v1/claims/{cid}/withdraw",
        headers={"Authorization": "Bearer student-token"},
        json={"reason": "Found my wallet at home"},
    )
    assert r_wd.status_code == 200
    assert r_wd.json()["status"] == "withdrawn"

    # Cannot update evidence after withdrawal (422)
    assert (
        client.patch(
            f"/api/v1/claims/{cid}/evidence",
            headers={"Authorization": "Bearer student-token"},
            json={"additional_notes": "Late update after withdrawal"},
        ).status_code
        == 422
    )


def test_stage6_rejection_fraudshield_signals_admin_review_and_rate_limits(stage6_env) -> None:
    client, _ = stage6_env

    # Create 3 distinct found items by finder
    founds = [
        _create_report(client, "finder-token", "found", item_name=f"Found Item #{idx}")
        for idx in range(3)
    ]

    # Student stu-1 claims all 3 unrelated found items + hits 2 unauthorized access denials on stu-2 claim
    f_extra = _create_report(client, "finder-token", "found", item_name="Extra Watch")
    stu2_claim_id = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student2-token"},
        json={"found_report_id": f_extra["report_id"], "statement": "Student 2 submitted claim for watch."},
    ).json()["id"]

    for _ in range(2):
        assert client.get(f"/api/v1/claims/{stu2_claim_id}", headers={"Authorization": "Bearer student-token"}).status_code == 403

    claim_ids: list[str] = []
    for f in founds:
        rc = client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer student-token"},
            json={"found_report_id": f["report_id"], "statement": f"Claiming {f['item_name']} with generic note."},
        )
        assert rc.status_code == 201
        claim_ids.append(rc.json()["id"])

    # Rapid evidence modifications (>=3) + 2 rejected claims
    for idx in range(3):
        client.patch(
            f"/api/v1/claims/{claim_ids[0]}/evidence",
            headers={"Authorization": "Bearer student-token"},
            json={"additional_notes": f"Changing claim story detail iteration {idx}."},
        )

    for cid in claim_ids[:2]:
        rej = client.post(
            f"/api/v1/claims/{cid}/review",
            headers={"Authorization": "Bearer finder-token"},
            json={"decision": "reject", "reason": "Details contradicted physical item"},
        )
        assert rej.status_code == 200
        assert rej.json()["status"] == "rejected"

    # Admin inspects claims + FraudShield risk explanation (non-admin gets 403)
    assert client.get("/api/v1/admin/claims", headers={"Authorization": "Bearer student-token"}).status_code == 403
    adm_claims = client.get("/api/v1/admin/claims", headers={"Authorization": "Bearer admin-token"})
    assert adm_claims.status_code == 200
    stu1_claim = next(c for c in adm_claims.json() if c["id"] == claim_ids[2])
    risk = stu1_claim["fraud_risk"]
    assert risk["risk_level"] in {"Needs review", "High risk"}
    assert risk["risk_score"] >= 30
    assert risk["auto_ban_applied"] is False
    assert risk["auto_decision_applied"] is False
    assert risk["requires_human_review"] is True
    assert len(risk["explanations"]) >= 2

    # Claim remains 'pending' (NOT auto-rejected!) and alerts are resolvable ONLY by Admin
    assert stu1_claim["status"] == "pending"
    alerts = client.get("/api/v1/admin/security-alerts", headers={"Authorization": "Bearer admin-token"}).json()
    assert len(alerts) >= 1
    alert_id = alerts[0]["id"]
    assert (
        client.post(
            f"/api/v1/admin/security-alerts/{alert_id}/resolve",
            headers={"Authorization": "Bearer student-token"},
            json={"decision": "resolve", "reason": "Non-admin attempt"},
        ).status_code
        == 403
    )
    r_res = client.post(
        f"/api/v1/admin/security-alerts/{alert_id}/resolve",
        headers={"Authorization": "Bearer admin-token"},
        json={"decision": "resolve", "reason": "Reviewed manually with student"},
    )
    assert r_res.status_code == 200
    assert r_res.json()["status"] == "resolved"

    # Public search never leaks private claim details or FraudShield risk
    r_search = client.get("/api/v1/items/search?report_type=found", headers={"Authorization": "Bearer student2-token"})
    assert "Changing claim story" not in r_search.text
    assert "risk_score" not in r_search.text

    # Sensitive claim submit rate limit (limit=15 per 60s -> hit remaining quota -> 429)
    hit_429 = False
    for i in range(16):
        res_lim = client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer student-token"},
            json={"found_report_id": founds[2]["report_id"], "statement": f"Rate limit probe #{i} statement"},
        )
        if res_lim.status_code == 429:
            hit_429 = True
            break
    assert hit_429 is True
