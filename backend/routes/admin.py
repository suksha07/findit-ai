"""Admin-only RBAC routes for report/claim moderation, user role management, and security audit logs."""

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from backend.auth import AuthenticatedUser, require_admin
from backend.models.auth import AdminRoleUpdateRequest, AuthUserSummary
from backend.models.items import AdminDecisionRequest
from backend.security import get_client_ip, validate_firestore_id
from backend.services.auth_service import auth_service
from backend.services.fraud_detection_service import fraud_detection_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service

router = APIRouter(prefix="/admin")


@router.get("/reports", summary="List all lost and found reports (Admin only)")
async def admin_list_reports(
    _: AuthenticatedUser = Depends(require_admin),
) -> dict[str, list[dict[str, Any]]]:
    return workflow_service.admin_list_reports()


@router.post("/reports/{report_type}/{report_id}/decision", summary="Moderate a lost or found report (Admin only)")
async def admin_moderate_report(
    report_type: Literal["lost", "found"],
    report_id: str,
    payload: AdminDecisionRequest,
    request: Request,
    admin_user: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return report_service.admin_moderate_report(
        admin_user=admin_user,
        report_type=report_type,
        report_id=report_id,
        decision=payload.decision,
        reason=payload.reason,
        ip_address=get_client_ip(request),
    )


@router.get("/claims", summary="List all ownership claims with FraudShield risk summaries (Admin only)")
async def admin_list_claims(
    status: str | None = Query(default=None, max_length=40),
    _: AuthenticatedUser = Depends(require_admin),
) -> list[dict[str, Any]]:
    return workflow_service.admin_list_claims(status_filter=status)


@router.post("/claims/{claim_id}/decision", summary="Approve, reject, or flag a claim (Admin only)")
async def admin_decide_claim(
    claim_id: str,
    payload: AdminDecisionRequest,
    request: Request,
    admin_user: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return workflow_service.admin_decide_claim(
        admin_user=admin_user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.post("/recovery/{claim_id}/decision", summary="Approve or reject a recovery request (Admin only)")
async def admin_decide_recovery(
    claim_id: str,
    payload: AdminDecisionRequest,
    request: Request,
    admin_user: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return workflow_service.admin_decide_claim(
        admin_user=admin_user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get("/security-alerts", summary="Review fraud and suspicious activity alerts (Admin only)")
async def admin_list_security_alerts(
    _: AuthenticatedUser = Depends(require_admin),
) -> list[dict[str, Any]]:
    return workflow_service.admin_list_security_alerts()


@router.post("/security-alerts/{alert_id}/resolve", summary="Mark a FraudShield alert reviewed/resolved (Admin only)")
async def admin_resolve_security_alert(
    alert_id: str,
    payload: AdminDecisionRequest,
    request: Request,
    admin_user: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    return fraud_detection_service.resolve_alert(
        admin_user=admin_user,
        alert_id=alert_id,
        reason=payload.reason,
        ip_address=get_client_ip(request),
    )


@router.get("/activity-logs", summary="Inspect redacted security activity logs (Admin only)")
async def admin_list_activity_logs(
    _: AuthenticatedUser = Depends(require_admin),
) -> list[dict[str, Any]]:
    return workflow_service.admin_list_activity_logs()


@router.get("/users", summary="List platform users without sensitive secrets (Admin only)")
async def admin_list_users(
    _: AuthenticatedUser = Depends(require_admin),
) -> list[dict[str, Any]]:
    return workflow_service.admin_list_users()


@router.patch("/users/{uid}/role", response_model=AuthUserSummary, summary="Update a user's RBAC role (Admin only)")
async def admin_update_role(
    uid: str,
    payload: AdminRoleUpdateRequest,
    request: Request,
    admin_user: AuthenticatedUser = Depends(require_admin),
) -> AuthUserSummary:
    clean_uid = validate_firestore_id(uid, field_name="uid")
    return await auth_service.admin_update_user_role(
        admin_user,
        target_uid=clean_uid,
        payload=payload,
        ip_address=get_client_ip(request),
    )
