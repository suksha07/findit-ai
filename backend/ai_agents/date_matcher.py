"""Timezone-aware UTC event timestamp matcher with tolerant approximate-date decay."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@dataclass(frozen=True)
class DateMatchResult:
    """Temporal similarity score and human-readable explanation."""

    score: float
    hours_difference: float
    reason: str | None = None
    conflict: str | None = None


def resolve_report_utc_timestamp(doc: dict[str, Any]) -> datetime | None:
    """Extract or reconstruct a UTC datetime from stored report fields and IANA timezone."""
    raw_utc = doc.get("event_timestamp_utc")
    if isinstance(raw_utc, datetime):
        return raw_utc.astimezone(timezone.utc) if raw_utc.tzinfo else raw_utc.replace(tzinfo=timezone.utc)
    if isinstance(raw_utc, str) and raw_utc.strip():
        try:
            parsed = datetime.fromisoformat(raw_utc.strip().replace("Z", "+00:00"))
            return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    raw_date = doc.get("event_date")
    raw_time = doc.get("event_time")
    if not raw_date or not raw_time:
        return None
    try:
        d = raw_date if isinstance(raw_date, date) else date.fromisoformat(str(raw_date).strip())
        t = raw_time if isinstance(raw_time, time) else time.fromisoformat(str(raw_time).strip())
        tz_name = str(doc.get("event_timezone") or "UTC").strip()
        try:
            tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            tz = timezone.utc
        local_dt = datetime.combine(d, t.replace(tzinfo=None)).replace(tzinfo=t.tzinfo or tz)
        return local_dt.astimezone(timezone.utc)
    except ValueError:
        return None


def evaluate_date_match(lost_doc: dict[str, Any], found_doc: dict[str, Any]) -> DateMatchResult:
    """
    Compare event timestamps in UTC using a tolerant decay curve so approximate dates
    still rank candidates instead of falsely rejecting valid matches.
    """
    lost_dt = resolve_report_utc_timestamp(lost_doc)
    found_dt = resolve_report_utc_timestamp(found_doc)

    if lost_dt is None or found_dt is None:
        return DateMatchResult(
            score=0.5,
            hours_difference=0.0,
            conflict="One or both reports lack complete event timestamps",
        )

    signed_diff_hours = (found_dt - lost_dt).total_seconds() / 3600.0
    abs_hours = abs(signed_diff_hours)

    if abs_hours <= 4.0:
        score = 1.0
        reason = "Reported within 4 hours of each other (UTC)"
    elif abs_hours <= 24.0:
        score = 0.90
        reason = "Reported on the same day / within 24 hours"
    elif abs_hours <= 72.0:
        score = 0.72
        reason = "Reported within 3 days of each other"
    elif abs_hours <= 168.0:
        score = 0.50
        reason = "Reported within 7 days of each other"
    elif abs_hours <= 720.0:
        score = 0.25
        reason = None
    else:
        score = 0.05
        reason = None

    conflict: str | None = None
    if abs_hours > 720.0:
        conflict = "Event dates are more than 30 days apart"
    elif signed_diff_hours < -24.0:
        conflict = "Found timestamp is more than 24h before reported lost timestamp (approximate date allowed)"

    return DateMatchResult(
        score=round(score, 4),
        hours_difference=round(abs_hours, 2),
        reason=reason,
        conflict=conflict,
    )
