"""Stage 7 strict Pydantic models and state machine for item recovery & handoff tracking."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.errors import InvalidOperationError
from backend.security import sanitize_text_input


class RecoveryStatus(str, Enum):
    """Explicit post-approval physical recovery lifecycle states."""

    AWAITING_HANDOFF = "awaiting_handoff"
    HANDOFF_SCHEDULED = "handoff_scheduled"
    HANDOFF_IN_PROGRESS = "handoff_in_progress"
    RECOVERED = "recovered"
    HANDOFF_CANCELLED = "handoff_cancelled"
    DISPUTED = "disputed"


TERMINAL_RECOVERY_STATUSES: frozenset[RecoveryStatus] = frozenset(
    {RecoveryStatus.RECOVERED, RecoveryStatus.HANDOFF_CANCELLED}
)

VALID_RECOVERY_TRANSITIONS: dict[RecoveryStatus, set[RecoveryStatus]] = {
    RecoveryStatus.AWAITING_HANDOFF: {
        RecoveryStatus.HANDOFF_SCHEDULED,
        RecoveryStatus.HANDOFF_IN_PROGRESS,
        RecoveryStatus.HANDOFF_CANCELLED,
        RecoveryStatus.DISPUTED,
    },
    RecoveryStatus.HANDOFF_SCHEDULED: {
        RecoveryStatus.HANDOFF_SCHEDULED,  # reschedule
        RecoveryStatus.HANDOFF_IN_PROGRESS,
        RecoveryStatus.HANDOFF_CANCELLED,
        RecoveryStatus.DISPUTED,
    },
    RecoveryStatus.HANDOFF_IN_PROGRESS: {
        RecoveryStatus.HANDOFF_SCHEDULED,  # reschedule if needed
        RecoveryStatus.HANDOFF_IN_PROGRESS,
        RecoveryStatus.RECOVERED,
        RecoveryStatus.HANDOFF_CANCELLED,
        RecoveryStatus.DISPUTED,
    },
    RecoveryStatus.DISPUTED: {
        RecoveryStatus.HANDOFF_SCHEDULED,  # admin resolution
        RecoveryStatus.HANDOFF_CANCELLED,  # admin resolution
    },
    RecoveryStatus.RECOVERED: set(),
    RecoveryStatus.HANDOFF_CANCELLED: set(),
}


def validate_recovery_transition(current: RecoveryStatus, target: RecoveryStatus) -> None:
    """Enforce valid recovery transitions on the backend."""
    if current in TERMINAL_RECOVERY_STATUSES:
        raise InvalidOperationError(f"Recovery is already finalized with terminal status '{current.value}'.")
    allowed = VALID_RECOVERY_TRANSITIONS.get(current, set())
    if target not in allowed:
        raise InvalidOperationError(f"Invalid recovery status transition from '{current.value}' to '{target.value}'.")


class _StrictRecoveryInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RecoveryScheduleRequest(_StrictRecoveryInput):
    """Propose or reschedule a safe recovery handoff window and public campus location."""

    handoff_location: str = Field(min_length=3, max_length=200)
    scheduled_time: datetime
    notes: str | None = Field(default=None, max_length=500)

    @field_validator("handoff_location", "notes")
    @classmethod
    def sanitize_fields(cls, value: str | None) -> str | None:
        return sanitize_text_input(value) if value is not None else None

    @model_validator(mode="after")
    def validate_schedule_window(self) -> "RecoveryScheduleRequest":
        dt = self.scheduled_time
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        if dt_utc < now - timedelta(hours=1):
            raise ValueError("scheduled_time cannot be more than 1 hour in the past.")
        if dt_utc > now + timedelta(days=30):
            raise ValueError("scheduled_time cannot be more than 30 days in the future.")
        self.scheduled_time = dt_utc
        return self


class RecoveryConfirmRequest(_StrictRecoveryInput):
    """Participant or admin confirmation during physical item handoff."""

    action: Literal["start_handoff", "confirm_recovered"] = "confirm_recovered"
    notes: str | None = Field(default=None, max_length=500)

    @field_validator("notes")
    @classmethod
    def sanitize_notes(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="notes") if value is not None else None


class RecoveryCancelOrDisputeRequest(_StrictRecoveryInput):
    """Reason provided when cancelling a handoff or reporting a recovery dispute."""

    reason: str = Field(min_length=5, max_length=500)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="reason")


class RecoveryResolveDisputeRequest(_StrictRecoveryInput):
    """Administrator-only resolution of a disputed recovery."""

    resolution: Literal["resume_handoff", "cancel_handoff"]
    reason: str = Field(min_length=5, max_length=500)
    handoff_location: str | None = Field(default=None, min_length=3, max_length=200)

    @field_validator("reason", "handoff_location")
    @classmethod
    def sanitize_fields(cls, value: str | None) -> str | None:
        return sanitize_text_input(value) if value is not None else None


class RecoveryTimelineEntry(BaseModel):
    """Timestamped action in recovery tracking."""

    status: str
    actor_role: str
    action: str
    timestamp_utc: str
    note: str | None = None


class RecoveryResponse(BaseModel):
    """Authorization-scoped recovery status and timeline."""

    recovery_id: str
    claim_id: str
    found_report_id: str
    lost_report_id: str | None = None
    status: RecoveryStatus
    handoff_location: str | None = None
    scheduled_time_utc: str | None = None
    notes: str | None = None
    claimant_confirmed: bool = False
    finder_confirmed: bool = False
    admin_confirmed: bool = False
    dispute_reason: str | None = None
    cancellation_reason: str | None = None
    timeline: list[RecoveryTimelineEntry] = Field(default_factory=list)
    created_at_utc: str
    updated_at_utc: str
