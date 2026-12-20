"""Pydantic schemas for claims, uploads, recovery, and admin moderation (re-exporting report models)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.models.claims import (
    ClaimAuditHistoryEntry,
    ClaimEvidenceUpdateRequest,
    ClaimRequestInfoPayload,
    ClaimResponse,
    ClaimReviewRequest,
    ClaimStatus,
    ClaimSubmitRequest,
    ClaimWithdrawRequest,
    validate_claim_transition,
)
from backend.models.recovery import (
    RecoveryCancelOrDisputeRequest,
    RecoveryConfirmRequest,
    RecoveryResolveDisputeRequest,
    RecoveryResponse,
    RecoveryScheduleRequest,
    RecoveryStatus,
    validate_recovery_transition,
)
from backend.models.reports import (
    FoundReportCreate,
    FoundReportUpdate,
    LostReportCreate,
    LostReportUpdate,
    PaginatedReportsResponse,
    ReportCategory,
    ReportResponse,
    ReportSearchFilters,
    ReportStatus,
    ReportStatusUpdate,
    ReportVisibility,
    StatusHistoryEntry,
)
from backend.security import sanitize_text_input, validate_firestore_id


class StrictInputModel(BaseModel):
    """Rejects unexpected keys on all incoming API payloads."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class VerificationAttemptRequest(StrictInputModel):
    """Verification answer submission (never echoed or logged)."""

    answer: str = Field(min_length=2, max_length=1000)

    @field_validator("answer")
    @classmethod
    def sanitize_answer(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="answer")


class RecoveryResponseRequest(StrictInputModel):
    """Finder response to coordinate authorized safe collection."""

    action: Literal["confirm_handoff_window", "confirm_recovered", "request_admin_review"]
    safe_location: str = Field(min_length=3, max_length=200)
    notes: str | None = Field(default=None, max_length=500)

    @field_validator("safe_location", "notes")
    @classmethod
    def sanitize_text(cls, value: str | None) -> str | None:
        return sanitize_text_input(value) if value is not None else None


class AdminDecisionRequest(StrictInputModel):
    """Admin decision on a report, claim, or recovery request."""

    decision: Literal["approve", "reject", "flag_suspicious", "resolve"]
    reason: str = Field(min_length=3, max_length=500)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="reason")


class ImageUploadResponse(BaseModel):
    """Metadata returned after storing a validated image in private Firebase Storage."""

    image_id: str
    storage_path: str
    content_type: str
    size_bytes: int
    scan_status: str
    visibility: str = "private"


class MatchReportSummary(BaseModel):
    """Privacy-redacted public summary of a lost or found report inside a match."""

    report_id: str
    report_type: Literal["lost", "found"]
    item_name: str
    category: ReportCategory
    description: str
    location: str
    event_date: str
    event_timezone: str = "UTC"
    status: ReportStatus
    has_image: bool = False


class MatchRecordResponse(BaseModel):
    """Explainable AI smart match record returned to authorized participants or admins."""

    match_id: str
    lost_report_id: str
    found_report_id: str
    overall_score: float
    match_label: str
    score_components: dict[str, Any]
    positive_reasons: list[str]
    conflicting_info: list[str]
    score_disclaimer: str
    algorithm_version: str
    gemini_used: bool = False
    image_matching_used: bool = False
    review_status: Literal["pending", "relevant", "dismissed"] = "pending"
    lost_summary: MatchReportSummary
    found_summary: MatchReportSummary
    created_at: datetime
    updated_at: datetime


class PaginatedMatchesResponse(BaseModel):
    """Paginated AI match list with real provider configuration status."""

    items: list[MatchRecordResponse]
    next_cursor: str | None = None
    count: int
    algorithm_version: str
    gemini_configured: bool = False
    image_matching_configured: bool = False


class MatchRefreshRequest(StrictInputModel):
    """Optional targeted refresh request for bounded AI re-matching."""

    report_type: Literal["lost", "found"] | None = None
    report_id: str | None = Field(default=None, max_length=128)

    @field_validator("report_id")
    @classmethod
    def check_report_id(cls, value: str | None) -> str | None:
        return validate_firestore_id(value, field_name="report_id") if value else None


class MatchRefreshResponse(BaseModel):
    """Summary returned after a bounded AI match refresh operation."""

    refreshed_reports: int
    matches_evaluated: int
    matches_persisted: int
    algorithm_version: str
    gemini_configured: bool
    image_matching_configured: bool


class MatchReviewRequest(StrictInputModel):
    """User or admin review action on a match suggestion (never approves claims or marks recovered)."""

    review_status: Literal["relevant", "dismissed"]
    reason: str | None = Field(default=None, min_length=3, max_length=300)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="reason") if value is not None else None


__all__ = [
    "AdminDecisionRequest",
    "ClaimAuditHistoryEntry",
    "ClaimEvidenceUpdateRequest",
    "ClaimRequestInfoPayload",
    "ClaimResponse",
    "ClaimReviewRequest",
    "ClaimStatus",
    "ClaimSubmitRequest",
    "ClaimWithdrawRequest",
    "FoundReportCreate",
    "FoundReportUpdate",
    "ImageUploadResponse",
    "LostReportCreate",
    "LostReportUpdate",
    "MatchRecordResponse",
    "MatchRefreshRequest",
    "MatchRefreshResponse",
    "MatchReportSummary",
    "MatchReviewRequest",
    "PaginatedMatchesResponse",
    "PaginatedReportsResponse",
    "RecoveryCancelOrDisputeRequest",
    "RecoveryConfirmRequest",
    "RecoveryResolveDisputeRequest",
    "RecoveryResponse",
    "RecoveryResponseRequest",
    "RecoveryScheduleRequest",
    "RecoveryStatus",
    "ReportCategory",
    "ReportResponse",
    "ReportSearchFilters",
    "ReportStatus",
    "ReportStatusUpdate",
    "ReportVisibility",
    "StatusHistoryEntry",
    "VerificationAttemptRequest",
    "validate_claim_transition",
    "validate_recovery_transition",
]
