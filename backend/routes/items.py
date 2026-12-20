"""RBAC-protected routes for lost/found reports, search, image delivery, status transitions, and recovery."""

from datetime import date
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Body, Depends, Query, Request, Response

from backend.auth import AuthenticatedUser, UserRole, get_current_user, require_roles, require_verified_email
from backend.config import Settings, get_settings
from backend.models.items import (
    ClaimEvidenceUpdateRequest,
    ClaimRequestInfoPayload,
    ClaimReviewRequest,
    ClaimSubmitRequest,
    ClaimWithdrawRequest,
    FoundReportCreate,
    FoundReportUpdate,
    LostReportCreate,
    LostReportUpdate,
    MatchRecordResponse,
    MatchRefreshRequest,
    MatchRefreshResponse,
    MatchReviewRequest,
    PaginatedMatchesResponse,
    PaginatedReportsResponse,
    RecoveryCancelOrDisputeRequest,
    RecoveryConfirmRequest,
    RecoveryResolveDisputeRequest,
    RecoveryResponse,
    RecoveryResponseRequest,
    RecoveryScheduleRequest,
    ReportCategory,
    ReportResponse,
    ReportSearchFilters,
    ReportStatus,
    ReportStatusUpdate,
    VerificationAttemptRequest,
)
from backend.security import check_user_and_ip_rate_limit, get_client_ip, rate_limit_dependency
from backend.services.ai_description_service import (
    DescriptionAssistRequest,
    DescriptionAssistResponse,
    ai_description_service,
)
from backend.services.claim_service import claim_service
from backend.services.maps_service import maps_service
from backend.services.matching_service import matching_service
from backend.services.n8n_service import n8n_service
from backend.services.recovery_service import recovery_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service
from backend.services.verification_service import verification_service

router = APIRouter()
write_rate_limit = Depends(rate_limit_dependency(scope="items_write", limit=30, window_seconds=60))
match_refresh_rate_limit = Depends(rate_limit_dependency(scope="matches_refresh", limit=10, window_seconds=60))


@router.post(
    "/items/lost",
    response_model=ReportResponse,
    status_code=201,
    dependencies=[write_rate_limit],
    summary="Report a lost item (Student, Finder, or Admin)",
)
async def create_lost_report(
    payload: LostReportCreate,
    request: Request,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> ReportResponse:
    return report_service.create_lost_report(
        user=user,
        payload=payload,
        ip_address=get_client_ip(request),
        background_tasks=background_tasks,
    )


@router.post(
    "/items/found",
    response_model=ReportResponse,
    status_code=201,
    dependencies=[write_rate_limit],
    summary="Report a found item (Student, Finder, or Admin)",
)
async def create_found_report(
    payload: FoundReportCreate,
    request: Request,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> ReportResponse:
    return report_service.create_found_report(
        user=user,
        payload=payload,
        ip_address=get_client_ip(request),
        background_tasks=background_tasks,
    )


@router.get(
    "/items/found/mine",
    summary="List found reports owned by the authenticated user",
)
async def list_my_found_reports(
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> list[dict[str, Any]]:
    return workflow_service.list_my_found_reports(user=user)


@router.get(
    "/items/mine",
    response_model=PaginatedReportsResponse,
    summary="List paginated lost or found reports owned by the authenticated user",
)
async def list_my_reports(
    report_type: Literal["lost", "found"] = Query(default="lost"),
    limit: int = Query(default=20, ge=1, le=50),
    cursor: str | None = Query(default=None, max_length=128),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> PaginatedReportsResponse:
    return report_service.get_user_reports(
        user=user,
        report_type=report_type,
        limit=limit,
        cursor=cursor,
    )


@router.get(
    "/items/search",
    response_model=PaginatedReportsResponse,
    summary="Search public lost/found report summaries with bounded Firestore pagination",
)
async def search_reports(
    report_type: Literal["lost", "found"] = Query(default="found"),
    q: str | None = Query(default=None, min_length=1, max_length=80),
    category: ReportCategory | None = Query(default=None),
    status: ReportStatus | None = Query(default=ReportStatus.ACTIVE),
    location_query: str | None = Query(default=None, max_length=100),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    sort_order: Literal["desc", "asc"] = Query(default="desc"),
    limit: int = Query(default=20, ge=1, le=50),
    cursor: str | None = Query(default=None, max_length=128),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> PaginatedReportsResponse:
    filters = ReportSearchFilters(
        report_type=report_type,
        keyword=q,
        category=category,
        status=status,
        location_query=location_query,
        date_from=date_from,
        date_to=date_to,
        sort_order=sort_order,
        limit=limit,
        cursor=cursor,
    )
    return report_service.search_reports(user=user, filters=filters)


@router.get(
    "/items/services-status",
    summary="Inspect non-secret availability status for Google Maps, Gemini AI, Vision, Firebase, and n8n",
)
async def get_external_services_status(
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    _ = user
    return {
        "integrations": settings.get_integration_status(),
        "n8n": n8n_service.get_status(settings),
        "maps": maps_service.get_client_config(settings),
    }


@router.get(
    "/items/maps-config",
    summary="Retrieve safe client map configuration and approximate-zone defaults",
)
async def get_maps_client_config(
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    _ = user
    return maps_service.get_client_config(settings)


@router.get(
    "/items/location-suggestions",
    summary="Suggest approximate public item locations via Google Places (with honest offline fallback)",
)
async def suggest_public_locations(
    q: str = Query(min_length=2, max_length=100),
    user: AuthenticatedUser = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    _ = user
    return await maps_service.suggest_locations(query=q, settings=settings)


@router.post(
    "/items/ai-assist",
    response_model=DescriptionAssistResponse,
    dependencies=[write_rate_limit],
    summary="Generate structured public description suggestions via Gemini (with deterministic local fallback)",
)
async def assist_item_description(
    payload: DescriptionAssistRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> DescriptionAssistResponse:
    check_user_and_ip_rate_limit(
        scope="ai_description_assist",
        request=request,
        uid=user.uid,
        limit=12,
        window_seconds=60,
    )
    return await ai_description_service.assist_description(payload=payload, settings=settings)


@router.get(
    "/items/{report_type}/{report_id}/image",
    summary="Deliver a short-lived signed URL for a report photograph with public/private authorization",
)
async def get_report_image(
    report_type: Literal["lost", "found"],
    report_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    return report_service.get_report_image_url(
        user=user,
        report_type=report_type,
        report_id=report_id,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/items/{report_type}/{report_id}",
    response_model=ReportResponse,
    summary="Retrieve a lost or found report by ID with ownership-based privacy redaction",
)
async def get_report_by_id(
    report_type: Literal["lost", "found"],
    report_id: str,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> ReportResponse:
    return report_service.get_report_by_id(
        user=user,
        report_type=report_type,
        report_id=report_id,
    )


@router.patch(
    "/items/lost/{report_id}",
    response_model=ReportResponse,
    dependencies=[write_rate_limit],
    summary="Update a lost report owned by the authenticated user",
)
async def update_my_lost_report(
    report_id: str,
    payload: LostReportUpdate,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> ReportResponse:
    return report_service.update_report(
        user=user,
        report_type="lost",
        report_id=report_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.patch(
    "/items/found/{report_id}",
    response_model=ReportResponse,
    dependencies=[write_rate_limit],
    summary="Update a found report owned by the authenticated user",
)
async def update_my_found_report(
    report_id: str,
    payload: FoundReportUpdate,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> ReportResponse:
    return report_service.update_report(
        user=user,
        report_type="found",
        report_id=report_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.patch(
    "/items/{report_type}/{report_id}/status",
    response_model=ReportResponse,
    dependencies=[write_rate_limit],
    summary="Transition report status transactionally (active -> recovered/closed, recovered -> closed)",
)
async def update_report_status(
    report_type: Literal["lost", "found"],
    report_id: str,
    payload: ReportStatusUpdate,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> ReportResponse:
    return report_service.update_report_status(
        user=user,
        report_type=report_type,
        report_id=report_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.delete(
    "/items/{report_type}/{report_id}",
    status_code=204,
    dependencies=[write_rate_limit],
    summary="Delete a lost or found report (Owner or Admin only)",
)
async def delete_report(
    report_type: Literal["lost", "found"],
    report_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> Response:
    report_service.delete_report(
        user=user,
        report_type=report_type,
        report_id=report_id,
        ip_address=get_client_ip(request),
    )
    return Response(status_code=204)


@router.get(
    "/matches",
    response_model=PaginatedMatchesResponse,
    summary="List paginated AI smart matches authorized for the authenticated user",
)
async def list_authorized_matches(
    report_id: str | None = Query(default=None, max_length=128),
    review_status: Literal["pending", "relevant", "dismissed"] | None = Query(default=None),
    min_score: float | None = Query(default=None, ge=0.0, le=1.0),
    limit: int = Query(default=20, ge=1, le=50),
    cursor: str | None = Query(default=None, max_length=128),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    settings: Settings = Depends(get_settings),
) -> PaginatedMatchesResponse:
    return matching_service.list_authorized_matches(
        user=user,
        report_id=report_id,
        review_status=review_status,
        min_score=min_score,
        limit=limit,
        cursor=cursor,
        settings=settings,
    )


@router.get(
    "/matches/{match_id}",
    response_model=MatchRecordResponse,
    summary="Retrieve details and score breakdown for an authorized AI match",
)
async def get_match_by_id(
    match_id: str,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> MatchRecordResponse:
    return matching_service.get_match_by_id(user=user, match_id=match_id)


@router.post(
    "/matches/refresh",
    response_model=MatchRefreshResponse,
    summary="Run bounded AI smart matching for an authorized report or caller's active reports",
)
async def refresh_matches(
    request: Request,
    payload: MatchRefreshRequest = Body(default_factory=MatchRefreshRequest),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    settings: Settings = Depends(get_settings),
) -> MatchRefreshResponse:
    check_user_and_ip_rate_limit(
        scope="matches_refresh",
        request=request,
        uid=user.uid,
        limit=10,
        window_seconds=60,
    )
    return await matching_service.refresh_matches(
        user=user,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/matches/{match_id}/review",
    response_model=MatchRecordResponse,
    dependencies=[write_rate_limit],
    summary="Mark an AI match suggestion as relevant or dismissed (never approves claims)",
)
async def review_match(
    match_id: str,
    payload: MatchReviewRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> MatchRecordResponse:
    return matching_service.review_match(
        user=user,
        match_id=match_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/claims/mine",
    summary="List ownership claims submitted by or referencing the authenticated user",
)
async def list_my_claims(
    status: str | None = Query(default=None, max_length=40),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    settings: Settings = Depends(get_settings),
) -> list[dict[str, Any]]:
    return claim_service.list_my_claims(user=user, status_filter=status, settings=settings)


@router.post(
    "/claims",
    status_code=201,
    summary="Submit an ownership claim (Student, Finder, or Admin)",
)
async def submit_claim(
    payload: ClaimSubmitRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    check_user_and_ip_rate_limit(
        scope="claims_submit",
        request=request,
        uid=user.uid,
        limit=15,
        window_seconds=60,
    )
    return claim_service.submit_claim(
        user=user,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.get(
    "/claims/{claim_id}",
    summary="View details for an authorized ownership claim (Claimant, Finder Reviewer, or Admin)",
)
async def get_claim_detail(
    claim_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return claim_service.get_claim_by_id(
        user=user,
        claim_id=claim_id,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.get(
    "/claims/{claim_id}/evidence-image",
    summary="Obtain a short-lived signed URL for private claim evidence image (Participants or Admin only)",
)
async def get_claim_evidence_image(
    claim_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return claim_service.get_claim_evidence_image_url(
        user=user,
        claim_id=claim_id,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.patch(
    "/claims/{claim_id}/evidence",
    summary="Add or update private ownership evidence for a claim",
)
async def update_claim_evidence(
    claim_id: str,
    payload: ClaimEvidenceUpdateRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    check_user_and_ip_rate_limit(
        scope="claims_evidence",
        request=request,
        uid=user.uid,
        limit=20,
        window_seconds=60,
    )
    return claim_service.update_claim_evidence(
        user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/claims/{claim_id}/verify",
    summary="Submit a verification attempt with attempt-limit fraud protection",
)
async def submit_verification_attempt(
    claim_id: str,
    payload: VerificationAttemptRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    check_user_and_ip_rate_limit(
        scope="claims_verify",
        request=request,
        uid=user.uid,
        limit=20,
        window_seconds=60,
    )
    return verification_service.submit_verification_attempt(
        user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/claims/{claim_id}/request-information",
    dependencies=[write_rate_limit],
    summary="Request additional ownership evidence from the claimant (Found owner or Admin)",
)
async def request_claim_information(
    claim_id: str,
    payload: ClaimRequestInfoPayload,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return verification_service.request_more_information(
        reviewer=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/claims/{claim_id}/review",
    dependencies=[write_rate_limit],
    summary="Approve or reject a claim transactionally (Found owner or Admin)",
)
async def review_claim(
    claim_id: str,
    payload: ClaimReviewRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return verification_service.review_claim(
        reviewer=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.post(
    "/claims/{claim_id}/withdraw",
    dependencies=[write_rate_limit],
    summary="Withdraw an eligible active claim (Claimant or Admin)",
)
async def withdraw_claim(
    claim_id: str,
    request: Request,
    payload: ClaimWithdrawRequest = Body(default_factory=ClaimWithdrawRequest),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return claim_service.withdraw_claim(
        user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        settings=settings,
    )


@router.get(
    "/recovery/mine",
    response_model=list[RecoveryResponse],
    summary="List recovery tracking records accessible to the authenticated participant or admin",
)
async def list_my_recoveries(
    limit: int = Query(default=25, ge=1, le=50),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> list[dict[str, Any]]:
    return recovery_service.list_my_recoveries(user=user, limit=limit)


@router.get(
    "/recovery/{claim_id}",
    response_model=RecoveryResponse,
    summary="View recovery workflow state, handoff window, and timeline for an approved claim",
)
async def get_recovery_status(
    claim_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> dict[str, Any]:
    return recovery_service.get_recovery(
        user=user,
        claim_id=claim_id,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/recovery/{claim_id}/schedule",
    response_model=RecoveryResponse,
    dependencies=[write_rate_limit],
    summary="Propose or reschedule a safe recovery handoff window (Claimant, Finder, or Admin)",
)
async def schedule_recovery_handoff(
    claim_id: str,
    payload: RecoveryScheduleRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return recovery_service.schedule_handoff(
        user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        background_tasks=background_tasks,
        settings=settings,
    )


@router.post(
    "/recovery/{claim_id}/confirm",
    response_model=RecoveryResponse,
    dependencies=[write_rate_limit],
    summary="Record handoff start or participant/admin recovery confirmation",
)
async def confirm_recovery_handoff(
    claim_id: str,
    payload: RecoveryConfirmRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return recovery_service.confirm_handoff(
        user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
        background_tasks=background_tasks,
        settings=settings,
    )


@router.post(
    "/recovery/{claim_id}/cancel",
    response_model=RecoveryResponse,
    dependencies=[write_rate_limit],
    summary="Cancel a scheduled or pending recovery handoff (Claimant, Finder, or Admin)",
)
async def cancel_recovery_handoff(
    claim_id: str,
    payload: RecoveryCancelOrDisputeRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return recovery_service.cancel_or_dispute(
        user=user,
        claim_id=claim_id,
        payload=payload,
        mode="cancel",
        ip_address=get_client_ip(request),
        background_tasks=background_tasks,
        settings=settings,
    )


@router.post(
    "/recovery/{claim_id}/dispute",
    response_model=RecoveryResponse,
    dependencies=[write_rate_limit],
    summary="Open a recovery dispute for administrator intervention",
)
async def dispute_recovery_handoff(
    claim_id: str,
    payload: RecoveryCancelOrDisputeRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return recovery_service.cancel_or_dispute(
        user=user,
        claim_id=claim_id,
        payload=payload,
        mode="dispute",
        ip_address=get_client_ip(request),
        background_tasks=background_tasks,
        settings=settings,
    )


@router.post(
    "/recovery/{claim_id}/resolve-dispute",
    response_model=RecoveryResponse,
    dependencies=[write_rate_limit],
    summary="Resolve a disputed recovery workflow (Admin only)",
)
async def resolve_recovery_dispute(
    claim_id: str,
    payload: RecoveryResolveDisputeRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> dict[str, Any]:
    return recovery_service.resolve_dispute(
        admin_user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/recovery/{claim_id}/respond",
    dependencies=[write_rate_limit],
    summary="Respond to a recovery request and coordinate authorized collection (Finder or Admin)",
)
async def respond_to_recovery(
    claim_id: str,
    payload: RecoveryResponseRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles(UserRole.FINDER, UserRole.ADMIN)),
    _: AuthenticatedUser = Depends(require_verified_email),
) -> dict[str, Any]:
    return workflow_service.respond_to_recovery(
        user=user,
        claim_id=claim_id,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/notifications",
    summary="View notifications scoped to the authenticated user",
)
async def list_notifications(
    category: str | None = Query(default=None, max_length=32),
    unread_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=100),
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> list[dict[str, Any]]:
    return workflow_service.list_notifications(
        user=user,
        category=category,
        unread_only=unread_only,
        limit=limit,
    )


@router.get(
    "/notifications/summary",
    summary="Get unread and total notification counts scoped to the authenticated user",
)
async def get_notifications_summary(
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> dict[str, int]:
    return workflow_service.get_notification_summary(user=user)


@router.post(
    "/notifications/read-all",
    summary="Mark all unread notifications owned by the authenticated user as read",
)
async def mark_all_notifications_read(
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> dict[str, int]:
    return workflow_service.mark_all_notifications_read(user=user)


@router.patch(
    "/notifications/{notification_id}/read",
    summary="Mark an authenticated user's notification as read",
)
async def mark_notification_read(
    notification_id: str,
    user: AuthenticatedUser = Depends(require_roles(UserRole.STUDENT, UserRole.FINDER, UserRole.ADMIN)),
) -> dict[str, Any]:
    return workflow_service.mark_notification_read(
        user=user,
        notification_id=notification_id,
    )
