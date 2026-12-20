"""[Pure Unit Tests] Isolated unit checks for security, RBAC role extraction, privacy masking, and report models."""

from datetime import date, time, timedelta

import pytest

from backend.auth import UserRole, extract_role
from backend.config import Settings
from backend.errors import PayloadTooLargeError, ValidationError
from backend.models.reports import (
    ReportStatus,
    to_utc_event_timestamp,
    validate_status_transition,
)
from backend.security import (
    EICAR_SIGNATURE,
    detect_image_magic_bytes,
    sanitize_filename,
    sanitize_text_input,
    scan_bytes_for_malware,
    validate_upload_metadata,
)
from backend.services.report_service import _mask_contact_info, _mask_public_location


def test_extract_role_handles_admin_claim_and_invalid_values() -> None:
    assert extract_role({"admin": True, "role": "student"}) == UserRole.ADMIN
    assert extract_role({"role": "finder"}) == UserRole.FINDER
    assert extract_role({"role": "superadmin"}) == UserRole.STUDENT
    assert extract_role({}) == UserRole.STUDENT


def test_privacy_masking_strips_contacts_and_room_details() -> None:
    masked_desc = _mask_contact_info("Reach me at alice@campus.edu or +91 98765 43210 asap.")
    assert "alice@campus.edu" not in masked_desc
    assert "98765" not in masked_desc
    assert "[contact hidden]" in masked_desc

    masked_loc = _mask_public_location("221B Engineering Block — Room 304, Desk 12")
    assert "221B" not in masked_loc
    assert "Room 304" not in masked_loc
    assert "Desk 12" not in masked_loc
    assert "approximate area" in masked_loc


def test_status_state_machine_and_timezone_conversion() -> None:
    validate_status_transition(ReportStatus.ACTIVE, ReportStatus.RECOVERED)
    validate_status_transition(ReportStatus.RECOVERED, ReportStatus.CLOSED)
    with pytest.raises(ValidationError):
        validate_status_transition(ReportStatus.CLOSED, ReportStatus.ACTIVE)

    utc_dt = to_utc_event_timestamp(date(2026, 12, 9), time(16, 45, 0), "Asia/Kolkata")
    assert utc_dt.hour == 11 and utc_dt.minute == 15

    with pytest.raises(ValueError):
        to_utc_event_timestamp(date.today() + timedelta(days=3), time(10, 0, 0), "UTC")


def test_upload_signatures_sanitization_and_malware_heuristic() -> None:
    settings = Settings(app_env="test", max_upload_size_mb=5, clamav_host="")
    assert detect_image_magic_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 12) == "jpeg"
    assert detect_image_magic_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8) == "png"
    assert detect_image_magic_bytes(b"RIFF\x24\x00\x00\x00WEBP" + b"\x00" * 4) == "webp"
    assert detect_image_magic_bytes(b"GIF89a" + b"\x00" * 10) is None

    assert sanitize_filename("wallet photo (1).png") == "wallet_photo_1_.png"
    with pytest.raises(ValidationError):
        sanitize_filename("../secret.png")
    with pytest.raises(PayloadTooLargeError):
        validate_upload_metadata("huge.png", 6 * 1024 * 1024, settings)

    # Without CLAMAV_HOST configured, only heuristic scan runs cleanly
    assert scan_bytes_for_malware(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16, settings) == "heuristic_clean"
    with pytest.raises(ValidationError):
        scan_bytes_for_malware(b"\x89PNG\r\n\x1a\n" + EICAR_SIGNATURE, settings)

    with pytest.raises(ValidationError):
        sanitize_text_input("bad $ne injection")
