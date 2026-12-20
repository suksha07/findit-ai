"""Strict Pydantic models, timezone normalization, and status state-machine for lost and found reports."""

from datetime import date, datetime, time, timedelta, timezone
from enum import Enum
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

from backend.errors import ValidationError
from backend.security import sanitize_text_input, validate_firestore_id


class ReportCategory(str, Enum):
    """Approved item categories for FindIt.AI."""

    ELECTRONICS = "electronics"
    WALLET_ID = "wallet_id"
    KEYS = "keys"
    BAG = "bag"
    JEWELRY = "jewelry"
    DOCUMENTS = "documents"
    ACCESSORIES = "accessories"
    CLOTHING = "clothing"
    OTHER = "other"


class ReportStatus(str, Enum):
    """Supported lifecycle statuses for lost and found reports."""

    ACTIVE = "active"
    RECOVERED = "recovered"
    CLOSED = "closed"


class ReportVisibility(str, Enum):
    """Document visibility policy for reports."""

    PUBLIC_SUMMARY = "public_summary"
    PRIVATE = "private"


VALID_STATUS_TRANSITIONS: dict[ReportStatus, set[ReportStatus]] = {
    ReportStatus.ACTIVE: {ReportStatus.RECOVERED, ReportStatus.CLOSED},
    ReportStatus.RECOVERED: {ReportStatus.CLOSED},
    ReportStatus.CLOSED: set(),
}


def validate_status_transition(current_status: ReportStatus, new_status: ReportStatus) -> None:
    """Enforce allowed backend report status transitions."""
    if current_status == new_status:
        return
    allowed = VALID_STATUS_TRANSITIONS.get(current_status, set())
    if new_status not in allowed:
        raise ValidationError(
            f"Invalid report status transition from '{current_status.value}' to '{new_status.value}'.",
            details={
                "current_status": current_status.value,
                "requested_status": new_status.value,
                "allowed_transitions": sorted(s.value for s in allowed),
            },
        )


def resolve_timezone(tz_name: str) -> ZoneInfo:
    """Validate an IANA timezone name (including Asia/Kolkata and UTC)."""
    cleaned = tz_name.strip()
    if not cleaned:
        raise ValueError("event_timezone cannot be empty.")
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unsupported or unknown timezone '{cleaned}'. Use an IANA name like 'Asia/Kolkata' or 'UTC'.") from exc


def to_utc_event_timestamp(event_date: date, event_time: time, tz_name: str) -> datetime:
    """
    Interpret local event_date + event_time in the given IANA timezone, convert to UTC,
    and reject future timestamps beyond a 5-minute clock-skew allowance.
    """
    tz = resolve_timezone(tz_name)
    naive = datetime.combine(event_date, event_time.replace(tzinfo=None))
    if event_time.tzinfo is not None:
        local_dt = datetime.combine(event_date, event_time)
    else:
        local_dt = naive.replace(tzinfo=tz)
    utc_dt = local_dt.astimezone(timezone.utc)

    now_utc = datetime.now(timezone.utc)
    if utc_dt > now_utc + timedelta(minutes=5):
        raise ValueError("event_date and event_time cannot be in the future.")
    return utc_dt


class StrictReportInput(BaseModel):
    """Base model forbidding unexpected fields and trimming whitespace."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class _BaseReportCreate(StrictReportInput):
    """Shared validation for lost and found report creation."""

    item_name: str = Field(
        min_length=2,
        max_length=100,
        validation_alias=AliasChoices("item_name", "title"),
    )
    category: ReportCategory
    description: str = Field(min_length=10, max_length=1000)
    location: str = Field(min_length=2, max_length=200)
    event_date: date
    event_time: time
    event_timezone: str = Field(default="UTC", min_length=2, max_length=64)
    image_id: str | None = Field(default=None, max_length=128)
    visibility: ReportVisibility = Field(default=ReportVisibility.PUBLIC_SUMMARY)
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0)
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0)
    location_consent: bool = Field(default=False)
    map_place_label: str | None = Field(default=None, max_length=160)

    @model_validator(mode="before")
    @classmethod
    def normalize_iso_datetime(cls, data: Any) -> Any:
        """
        Accept either (event_date, event_time, event_timezone) or an ISO datetime
        in `event_time` when `event_date` is omitted.
        """
        if not isinstance(data, dict):
            return data
        copied = dict(data)
        if "event_date" not in copied and isinstance(copied.get("event_time"), str):
            raw_time = copied["event_time"].strip()
            if "T" in raw_time or " " in raw_time:
                parsed = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
                parsed_utc = parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
                copied["event_date"] = parsed_utc.date().isoformat()
                copied["event_time"] = parsed_utc.time().replace(tzinfo=None).isoformat(timespec="seconds")
        return copied

    @field_validator("item_name", "description", "location")
    @classmethod
    def sanitize_text(cls, value: str) -> str:
        cleaned = sanitize_text_input(value)
        if not cleaned.strip():
            raise ValueError("Field cannot be blank.")
        return cleaned

    @field_validator("map_place_label")
    @classmethod
    def sanitize_map_label(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="map_place_label") if value is not None else None

    @field_validator("event_timezone")
    @classmethod
    def validate_tz(cls, value: str) -> str:
        resolve_timezone(value)
        return value.strip()

    @field_validator("image_id")
    @classmethod
    def check_image_id(cls, value: str | None) -> str | None:
        return validate_firestore_id(value, field_name="image_id") if value else None

    @model_validator(mode="after")
    def validate_event_timestamp(self) -> "_BaseReportCreate":
        to_utc_event_timestamp(self.event_date, self.event_time, self.event_timezone)
        has_lat = self.latitude is not None
        has_lng = self.longitude is not None
        if has_lat != has_lng:
            raise ValueError("Both latitude and longitude must be provided together.")
        if (has_lat or has_lng) and not self.location_consent:
            raise ValueError("Map coordinates can only be stored when location_consent is explicitly granted.")
        return self


class LostReportCreate(_BaseReportCreate):
    """Strict validated lost-item report creation model."""

    private_traits: str = Field(min_length=5, max_length=1000)

    @field_validator("private_traits")
    @classmethod
    def sanitize_private(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="private_traits")


class FoundReportCreate(_BaseReportCreate):
    """Strict validated found-item report creation model."""

    private_details: str = Field(min_length=5, max_length=1000)

    @field_validator("private_details")
    @classmethod
    def sanitize_private(cls, value: str) -> str:
        return sanitize_text_input(value, field_name="private_details")


class _BaseReportUpdate(StrictReportInput):
    """Shared partial update fields for lost and found reports."""

    item_name: str | None = Field(
        default=None,
        min_length=2,
        max_length=100,
        validation_alias=AliasChoices("item_name", "title"),
    )
    category: ReportCategory | None = None
    description: str | None = Field(default=None, min_length=10, max_length=1000)
    location: str | None = Field(default=None, min_length=2, max_length=200)
    event_date: date | None = None
    event_time: time | None = None
    event_timezone: str | None = Field(default=None, min_length=2, max_length=64)
    status: ReportStatus | None = None
    visibility: ReportVisibility | None = None
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0)
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0)
    location_consent: bool | None = None
    map_place_label: str | None = Field(default=None, max_length=160)

    @field_validator("item_name", "description", "location", "map_place_label")
    @classmethod
    def sanitize_optional(cls, value: str | None) -> str | None:
        return sanitize_text_input(value) if value is not None else None

    @field_validator("event_timezone")
    @classmethod
    def validate_optional_tz(cls, value: str | None) -> str | None:
        if value is not None:
            resolve_timezone(value)
            return value.strip()
        return None

    @model_validator(mode="after")
    def check_optional_timestamp(self) -> "_BaseReportUpdate":
        tz_name = self.event_timezone or "UTC"
        if self.event_date is not None and self.event_time is not None:
            to_utc_event_timestamp(self.event_date, self.event_time, tz_name)
        elif self.event_date is not None:
            to_utc_event_timestamp(self.event_date, time(0, 0, 0), tz_name)
        has_lat = self.latitude is not None
        has_lng = self.longitude is not None
        if has_lat != has_lng:
            raise ValueError("Both latitude and longitude must be provided together.")
        if (has_lat or has_lng) and self.location_consent is False:
            raise ValueError("Map coordinates cannot be updated without location_consent.")
        return self


class LostReportUpdate(_BaseReportUpdate):
    """Strict partial update model for lost reports."""

    private_traits: str | None = Field(default=None, min_length=5, max_length=1000)

    @field_validator("private_traits")
    @classmethod
    def sanitize_private(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="private_traits") if value is not None else None


class FoundReportUpdate(_BaseReportUpdate):
    """Strict partial update model for found reports."""

    private_details: str | None = Field(default=None, min_length=5, max_length=1000)

    @field_validator("private_details")
    @classmethod
    def sanitize_private(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="private_details") if value is not None else None


class ReportStatusUpdate(StrictReportInput):
    """Explicit status transition request."""

    status: ReportStatus
    reason: str | None = Field(default=None, min_length=3, max_length=300)

    @field_validator("reason")
    @classmethod
    def sanitize_reason(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="reason") if value is not None else None


class StatusHistoryEntry(BaseModel):
    """Audit trail entry stored inside report status_history."""

    from_status: str
    to_status: str
    changed_by: str
    changed_at: datetime
    reason: str | None = None


class ReportResponse(BaseModel):
    """Privacy-aware report representation returned to API callers."""

    report_id: str
    report_type: Literal["lost", "found"]
    item_name: str
    category: ReportCategory
    description: str
    location: str
    event_date: str
    event_time: str
    event_timezone: str = "UTC"
    event_timestamp_utc: datetime | None = None
    status: ReportStatus
    visibility: ReportVisibility
    created_at: datetime
    updated_at: datetime
    has_image: bool = False
    has_coordinates: bool = False
    location_consent: bool = False
    approximate_latitude: float | None = None
    approximate_longitude: float | None = None
    # Populated ONLY for the verified report owner or an admin
    latitude: float | None = None
    longitude: float | None = None
    map_place_label: str | None = None
    owner_uid: str | None = None
    image_id: str | None = None
    private_traits: str | None = None
    private_details: str | None = None
    status_history: list[StatusHistoryEntry] | None = None


class PaginatedReportsResponse(BaseModel):
    """Paginated list of reports with next-page cursor."""

    items: list[ReportResponse]
    next_cursor: str | None = None
    count: int


class ReportSearchFilters(StrictReportInput):
    """Validated query filters for bounded public lost/found search."""

    report_type: Literal["lost", "found"] = Field(default="found")
    keyword: str | None = Field(default=None, min_length=1, max_length=80)
    category: ReportCategory | None = None
    status: ReportStatus | None = Field(default=ReportStatus.ACTIVE)
    location_query: str | None = Field(default=None, min_length=1, max_length=100)
    date_from: date | None = None
    date_to: date | None = None
    sort_order: Literal["desc", "asc"] = Field(default="desc")
    limit: int = Field(default=20, ge=1, le=50)
    cursor: str | None = Field(default=None, max_length=128)

    @field_validator("keyword", "location_query")
    @classmethod
    def sanitize_search(cls, value: str | None) -> str | None:
        return sanitize_text_input(value, field_name="search_query", allow_newlines=False) if value else None

    @field_validator("cursor")
    @classmethod
    def check_cursor(cls, value: str | None) -> str | None:
        return validate_firestore_id(value, field_name="cursor") if value else None

    @model_validator(mode="after")
    def check_date_range(self) -> "ReportSearchFilters":
        if self.date_from and self.date_to and self.date_from > self.date_to:
            raise ValueError("date_from cannot be after date_to.")
        return self
