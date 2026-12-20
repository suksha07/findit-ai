"""Strict Pydantic schemas and state-machine transitions for Stage 6 ownership verification claims."""

from __future__ import annotations

from datetime import date, datetime, timezone
from enum import Enum
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.errors import ValidationError
from backend.security import sanitize_text_input, validate_firestore_id

DISALLOWED_GOV_FINANCIAL_PATTERN = re.compile(
    r"\b(?:aadhaar|aadhar|pan\s+card|pan\s+number|cvv|routing\s+number|bank\s+account|iban|swift|passport\s+number)\b",
    re.IGNORECASE,
)


class ClaimStatus(str, Enum):
    """Lifecycle states for Stage 6 ownership verification claims."""

    PENDING = "pending"
    NEEDS_MORE_INFORMATION = "needs_more_information"
    UNDER_REVIEW = "under_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"


TERMINAL_CLAIM_STATUSES = {
    ClaimStatus.APPROVED,
    ClaimStatus.REJECTED,
    ClaimStatus.WITHDRAWN,
}

VALID_CLAIM_TRANSITIONS: dict[ClaimStatus, set[ClaimStatus]] = {
    ClaimStatus.PENDING: {
        ClaimStatus.UNDER_REVIEW,
        ClaimStatus.NEEDS_MORE_INFORMATION,
        ClaimStatus.APPROVED,
        ClaimStatus.REJECTED,
        ClaimStatus.WITHDRAWN,
    },
    ClaimStatus.NEEDS_MORE_INFORMATION: {
        ClaimStatus.UNDER_REVIEW,
        ClaimStatus.APPROVED,
        ClaimStatus.REJECTED,
        ClaimStatus.WITHDRAWN,
    },
    ClaimStatus.UNDER_REVIEW: {
        ClaimStatus.NEEDS_MORE_INFORMATION,
        ClaimStatus.APPROVED,
        ClaimStatus.REJECTED,
        ClaimStatus.WITHDRAWN,
    },
    ClaimStatus.APPROVED: set(),
    ClaimStatus.REJECTED: set(),
    ClaimStatus.WITHDRAWN: set(),
}


def validate_claim_transition(current_status: ClaimStatus, new_status: ClaimStatus) -> None:
    """Enforce valid Stage 6 claim state transitions on the backend."""
    if current_status == new_status:
        return
    allowed = VALID_CLAIM_TRANSITIONS.get(current_status, set())
    if new_status not in allowed:
        raise ValidationError(
            f"Invalid claim status transition from '{current_status.value}' to '{new_status.value}'.",
            details={
                "current_status": current_status.value,
                "requested_status": new_status.value,
                "allowed_transitions": sorted(s.value for s in allowed),
            },
        )


def _sanitize_evidence_text(value: str, *, field_name: str) -> str:
    if DISALLOWED_GOV_FINANCIAL_PATTERN.search(value):
        raise ValueError(
            f"{field_name} cannot collect Aadhaar, PAN, banking, or unnecessary government ID data."
        )
    return sanitize_text_input(value, field_name=field_name)


def _validate_past_or_present_date(value: date | None) -> date | None:
    if value is not None and value > datetime.now(timezone.utc).date():
        raise ValueError("approximate_purchase_date cannot be in the future.")
    return value


class StrictClaimInput(BaseModel):
    """Base schema rejecting unexpected fields and trimming whitespace."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ClaimSubmitRequest(StrictClaimInput):
    """Claim submission linking a found report (and optionally a lost report) with private evidence."""

    found_report_id: str = Field(min_length=1, max_length=128)
    lost_report_id: str | None = Field(default=None, max_length=128)
    statement: str = Field(min_length=10, max_length=1000)
    distinctive_characteristics: str | None = Field(default=None, min_length=3, max_length=1000)
    purchase_details: str | None = Field(default=None, min_length=3, max_length=500)
    approximate_purchase_date: date | None = None
    private_identifying_details: str | None = Field(default=None, min_length=3, max_length=1000)
    evidence_image_id: str | None = Field(default=None, max_length=128)
    verification_answers: list[str] | None = Field(default=None, max_length=5)

    @field_validator("found_report_id", "lost_report_id")
    @classmethod
    def check_report_ids(cls, value: str | None) -> str | None:
        return validate_firestore_id(value, field_name="report_id") if value else None

    @field_validator("evidence_image_id")
    @classmethod
    def check_evidence_image_id(cls, value: str | None) -> str | None:
        return validate_firestore_id(value, field_name="evidence_image_id") if value else None

    @field_validator(
        "statement",
        "distinctive_characteristics",
        "purchase_details",
        "private_identifying_details",
    )
    @classmethod
    def sanitize_fields(cls, value: str | None, info: Any) -> str | None:
        return _sanitize_evidence_text(value, field_name=info.field_name) if value is not None else None

    @field_validator("approximate_purchase_date")
    @classmethod
    def check_purchase_date(cls, value: date | None) -> date | None:
        return _validate_past_or_present_date(value)

    @field_validator("verification_answers")
    @classmethod
    def sanitize_answers(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        cleaned: list[str] = []
        for idx, ans in enumerate(values):
            item = _sanitize_evidence_text(ans, field_name=f"verification_answers[{idx}]")
            if len(item) < 2 or len(item) > 500:
                raise ValueError("Each verification answer must be 2-500 characters.")
            cleaned.append(item)
        return cleaned


class ClaimEvidenceUpdateRequest(StrictClaimInput):
    """Claimant submission adding/updating private ownership evidence or answers."""

    distinctive_characteristics: str | None = Field(default=None, min_length=3, max_length=1000)
    purchase_details: str | None = Field(default=None, min_length=3, max_length=500)
    approximate_purchase_date: date | None = None
    private_identifying_details: str | None = Field(default=None, min_length=3, max_length=1000)
    additional_notes: str | None = Field(default=None, min_length=3, max_length=1000)
    evidence_image_id: str | None = Field(default=None, max_length=128)
    verification_answers: list[str] | None = Field(default=None, max_length=5)

    @field_validator("evidence_image_id")
    @classmethod
    def check_evidence_image_id(cls, value: str | None) -> str | None:
        return validate_firestore_id(value, field_name="evidence_image_id") if value else None

    @field_validator(
        "distinctive_characteristics",
        "purchase_details",
        "private_identifying_details",
        "additional_notes",
    )
    @classmethod
    def sanitize_fields(cls, value: str | None, info: Any) -> str | None:
        return _sanitize_evidence_text(value, field_name=info.field_name) if value is not None else None

    @field_validator("approximate_purchase_date")
    @classmethod
    def check_purchase_date(cls, value: date | None) -> date | None:
        return _validate_past_or_present_date(value)

    @field_validator("verification_answers")
    @classmethod
    def sanitize_answers(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        cleaned: list[str] = []
        for idx, ans in enumerate(values):
            item = _sanitize_evidence_text(ans, field_name=f"verification_answers[{idx}]")
            if len(item) < 2 or len(item) > 500:
                raise ValueError("Each verification answer must be 2-500 characters.")
            cleaned.append(item)
        return cleaned


class ClaimRequestInfoPayload(StrictClaimInput):
    """Reviewer or admin request asking claimant for specific clarifying ownership details."""

    question: str = Field(min_length=5, max_length=500)

    @field_validator("question")
    @classmethod
    def sanitize_question(cls, value: str) -> str:
        return _sanitize_evidence_text(value, field_name="question")


class ClaimReviewRequest(StrictClaimInput):
    """Authorized found-report owner or admin review decision."""

    decision: Literal["approve", "reject"]
    reason: str = Field(min_length=5, max_length=500)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="reason")


class ClaimWithdrawRequest(StrictClaimInput):
    """Claimant withdrawal payload for an active/non-terminal claim."""

    reason: str | None = Field(default=None, min_length=3, max_length=300)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="reason") if value is not None else None


class ClaimAuditHistoryEntry(BaseModel):
    """Sanitized status/review history entry on a claim."""

    from_status: str
    to_status: str
    actor_role: str
    changed_at_utc: str
    note: str | None = None


class ClaimResponse(BaseModel):
    """Privacy-safe claim representation (never reveals found item's secret private_details to claimant)."""

    id: str
    found_report_id: str
    lost_report_id: str | None = None
    status: str
    attempt_count: int = 0
    statement: str | None = None
    distinctive_characteristics: str | None = None
    purchase_details: str | None = None
    approximate_purchase_date: str | None = None
    private_identifying_details: str | None = None
    additional_notes: str | None = None
    verification_answers: list[str] | None = None
    has_evidence_image: bool = False
    info_request_question: str | None = None
    review_reason: str | None = None
    safe_location: str | None = None
    is_claimant: bool = False
    is_finder: bool = False
    history: list[ClaimAuditHistoryEntry] = Field(default_factory=list)
    created_at_utc: str | None = None
    updated_at_utc: str | None = None
    # Populated ONLY for Admin callers; never exposed to regular claimants or finders
    fraud_risk: dict[str, Any] | None = None
