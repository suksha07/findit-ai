"""Stage 7 Part A: Pre-implementation audit fixes for Stage 5/6 concerns."""

from __future__ import annotations

from fastapi import BackgroundTasks
import pytest

from backend.services.fraud_detection_service import MAX_RISK_SCORE, RISK_SIGNAL_WEIGHTS, fraud_detection_service
from backend.services.matching_service import matching_service
import backend.services.matching_service as matching_mod
from tests.test_verification_fraud_stage6 import _create_report, stage6_env  # noqa: F401


def test_part_a_background_matching_backlog_limit_enforced() -> None:
    tasks = BackgroundTasks()
    original_pending = matching_mod._pending_match_tasks
    try:
        with matching_mod._pending_match_lock:
            matching_mod._pending_match_tasks = matching_mod._MAX_PENDING_MATCH_TASKS
        scheduled = matching_service.schedule_background_match(
            tasks,
            report_type="lost",
            report_data={"report_id": "LST-CAP-1"},
        )
        assert scheduled is False
        assert len(tasks.tasks) == 0
    finally:
        with matching_mod._pending_match_lock:
            matching_mod._pending_match_tasks = original_pending


def test_part_a_fraudshield_weights_normalized_to_100_and_duplicate_recorded(stage6_env) -> None:
    client, _ = stage6_env
    assert sum(RISK_SIGNAL_WEIGHTS.values()) == 100
    assert MAX_RISK_SCORE == 100

    found = _create_report(client, "finder-token", "found")
    assert (
        client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer student-token"},
            json={"found_report_id": found["report_id"], "statement": "Primary genuine ownership claim."},
        ).status_code
        == 201
    )

    # Duplicate active claim on same found item -> 409 AND recorded in FraudShield
    assert (
        client.post(
            "/api/v1/claims",
            headers={"Authorization": "Bearer student-token"},
            json={"found_report_id": found["report_id"], "statement": "Duplicate active claim submission."},
        ).status_code
        == 409
    )

    risk = fraud_detection_service.evaluate_user_risk(uid="stu-1")
    assert "duplicate_claim_attempts" in risk["signals"]
    assert risk["max_risk_score"] == 100
    assert risk["score_scale"] == "0-100"
    assert 0 <= risk["risk_score"] <= 100


def test_part_a_admin_decide_claim_and_four_role_permission_matrix(stage6_env) -> None:
    client, _ = stage6_env
    found = _create_report(client, "finder-token", "found")

    c_resp = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student-token"},
        json={"found_report_id": found["report_id"], "statement": "My black Sony earbuds lost on Tuesday."},
    )
    assert c_resp.status_code == 201
    claim_id = c_resp.json()["id"]

    # 1. Claimant cannot request info or approve/reject own claim
    assert (
        client.post(
            f"/api/v1/claims/{claim_id}/request-information",
            headers={"Authorization": "Bearer student-token"},
            json={"question": "Self request test?"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/claims/{claim_id}/review",
            headers={"Authorization": "Bearer student-token"},
            json={"decision": "approve", "reason": "Claimant cannot self-approve"},
        ).status_code
        == 403
    )

    # 2. Unrelated user cannot read, edit, request-info, review, withdraw, or admin-decide
    for method, url, payload in [
        ("GET", f"/api/v1/claims/{claim_id}", None),
        ("PATCH", f"/api/v1/claims/{claim_id}/evidence", {"additional_notes": "Hijack attempt note"}),
        ("POST", f"/api/v1/claims/{claim_id}/request-information", {"question": "Unrelated question?"}),
        ("POST", f"/api/v1/claims/{claim_id}/review", {"decision": "reject", "reason": "Unrelated reject"}),
        ("POST", f"/api/v1/claims/{claim_id}/withdraw", {"reason": "Unrelated withdraw"}),
        ("POST", f"/api/v1/admin/claims/{claim_id}/decision", {"decision": "approve", "reason": "Not admin"}),
    ]:
        res = client.request(method, url, headers={"Authorization": "Bearer student2-token"}, json=payload)
        assert res.status_code == 403

    # 3. Finder cannot withdraw claimant's claim or update claimant evidence, and cannot call admin endpoint
    assert (
        client.patch(
            f"/api/v1/claims/{claim_id}/evidence",
            headers={"Authorization": "Bearer finder-token"},
            json={"additional_notes": "Finder editing claimant evidence"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/claims/{claim_id}/withdraw",
            headers={"Authorization": "Bearer finder-token"},
            json={"reason": "Finder withdrawing"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/admin/claims/{claim_id}/decision",
            headers={"Authorization": "Bearer finder-token"},
            json={"decision": "approve", "reason": "Not an admin"},
        ).status_code
        == 403
    )

    # 4. Admin flags suspicious -> stays within valid ClaimStatus ('under_review') with flagged_for_review=True
    r_flag = client.post(
        f"/api/v1/admin/claims/{claim_id}/decision",
        headers={"Authorization": "Bearer admin-token"},
        json={"decision": "flag_suspicious", "reason": "Manual verification requested by moderator"},
    )
    assert r_flag.status_code == 200
    assert r_flag.json()["status"] == "under_review"
    assert r_flag.json()["flagged_for_review"] is True

    # 5. Admin approves via /admin/claims/{id}/decision -> terminal 'approved', second decision conflicts (409)
    r_approve = client.post(
        f"/api/v1/admin/claims/{claim_id}/decision",
        headers={"Authorization": "Bearer admin-token"},
        json={"decision": "approve", "reason": "Evidence confirmed after review"},
    )
    assert r_approve.status_code == 200
    assert r_approve.json()["status"] == "approved"

    r_second = client.post(
        f"/api/v1/admin/claims/{claim_id}/decision",
        headers={"Authorization": "Bearer admin-token"},
        json={"decision": "reject", "reason": "Late post-approval reversal"},
    )
    assert r_second.status_code == 409
