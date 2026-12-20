"""Comprehensive Stage 4B tests for Lost & Found APIs, Search, Image Delivery, Timezones, and Security."""

from fastapi.testclient import TestClient
import pytest

from backend.config import Settings
from backend.errors import ExternalServiceError
from backend.main import create_app
from backend.security import rate_limiter
from backend.services.audit_service import audit_logger
from backend.services.fraud_service import fraud_service
from backend.services.report_service import report_service
from backend.services.storage_service import storage_service
from tests.test_security_stage3 import VALID_JPEG, VALID_PNG, FakeFirebaseManager


@pytest.fixture()
def api_env(monkeypatch: pytest.MonkeyPatch):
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
    monkeypatch.setattr(report_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(storage_service, "_manager", fake_mgr)
    monkeypatch.setattr(audit_logger, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_service, "_manager", fake_mgr)

    settings = Settings(
        app_env="test",
        rate_limit_requests=200,
        auth_rate_limit_requests=10,
        max_upload_size_mb=5,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, fake_mgr


def test_lost_and_found_full_crud_and_auth_errors(api_env) -> None:
    client, _ = api_env

    lost_payload = {
        "item_name": "Kindle Paperwhite",
        "category": "electronics",
        "description": "Black e-reader in fabric sleeve left at reading room.",
        "location": "Main Library — 2nd Floor",
        "event_date": "2026-12-09",
        "event_time": "16:45:00",
        "event_timezone": "Asia/Kolkata",
        "private_traits": "Lockscreen shows mountain sketch",
    }

    # Missing & invalid token -> 401
    assert client.post("/api/v1/items/lost", json=lost_payload).status_code == 401
    assert (
        client.post(
            "/api/v1/items/lost",
            headers={"Authorization": "Bearer wrong-token"},
            json=lost_payload,
        ).status_code
        == 401
    )

    # Missing required fields -> 422
    assert (
        client.post(
            "/api/v1/items/lost",
            headers={"Authorization": "Bearer student-token"},
            json={"item_name": "Kindle"},
        ).status_code
        == 422
    )

    # Create lost report -> 201 + Asia/Kolkata converted to UTC
    r_lost = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json=lost_payload,
    )
    assert r_lost.status_code == 201
    lost_data = r_lost.json()
    lost_id = lost_data["report_id"]
    assert lost_data["event_timezone"] == "Asia/Kolkata"
    # 16:45 IST == 11:15 UTC
    assert lost_data["event_time"] == "11:15:00"

    # Unauthorized update/delete by another student -> 403
    assert (
        client.patch(
            f"/api/v1/items/lost/{lost_id}",
            headers={"Authorization": "Bearer student2-token"},
            json={"description": "Trying unauthorized modification of description."},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/items/lost/{lost_id}",
            headers={"Authorization": "Bearer student2-token"},
        ).status_code
        == 403
    )

    # Owner update -> 200; delete -> 204
    assert (
        client.patch(
            f"/api/v1/items/lost/{lost_id}",
            headers={"Authorization": "Bearer student-token"},
            json={"description": "Updated description: Kindle Paperwhite in blue sleeve."},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/items/lost/{lost_id}",
            headers={"Authorization": "Bearer student-token"},
        ).status_code
        == 204
    )

    # Found report full CRUD (both Student and Finder allowed)
    found_payload = {
        "item_name": "Titanium Water Bottle",
        "category": "other",
        "description": "Insulated silver flask found near sports complex bleachers.",
        "location": "Sports Complex — Bleacher Row 4",
        "event_date": "2026-12-09",
        "event_time": "09:15:00",
        "private_details": "Blue sticker on underside base",
    }
    r_found = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json=found_payload,
    )
    assert r_found.status_code == 201
    found_id = r_found.json()["report_id"]

    assert client.get("/api/v1/items/found/mine", headers={"Authorization": "Bearer finder-token"}).status_code == 200
    assert (
        client.patch(
            f"/api/v1/items/found/{found_id}",
            headers={"Authorization": "Bearer student-token"},
            json={"description": "Unauthorized student update attempt."},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/items/found/{found_id}",
            headers={"Authorization": "Bearer finder-token"},
            json={"description": "Updated description: silver titanium flask with loop cap."},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/items/found/{found_id}",
            headers={"Authorization": "Bearer finder-token"},
        ).status_code
        == 204
    )


def test_public_search_filters_pagination_and_private_exclusion(api_env) -> None:
    client, _ = api_env

    reports = [
        {
            "item_name": "Dell Laptop Adapter",
            "category": "electronics",
            "description": "Black 90W charger found near lecture hall entrance.",
            "location": "Physics Block — Room 102",
            "event_date": "2026-12-08",
            "event_time": "10:00:00",
            "visibility": "public_summary",
            "private_details": "Tape wrapped around plug",
        },
        {
            "item_name": "Dell Wireless Mouse",
            "category": "electronics",
            "description": "Compact black mouse found at cafe table.",
            "location": "Student Cafe — Table 7",
            "event_date": "2026-12-09",
            "event_time": "12:00:00",
            "visibility": "public_summary",
            "private_details": "Serial ends with 8821",
        },
        {
            "item_name": "Dell Confidential Laptop",
            "category": "electronics",
            "description": "Silver ultrabook kept private for admin intake.",
            "location": "Admin Office — Desk 1",
            "event_date": "2026-12-09",
            "event_time": "13:00:00",
            "visibility": "private",
            "private_details": "Asset tag 9901",
        },
    ]
    created_ids = []
    for rep in reports:
        res = client.post(
            "/api/v1/items/found",
            headers={"Authorization": "Bearer finder-token"},
            json=rep,
        )
        assert res.status_code == 201
        created_ids.append(res.json()["report_id"])

    # Mark first report recovered so status filter can isolate active vs recovered
    assert (
        client.patch(
            f"/api/v1/items/found/{created_ids[0]}/status",
            headers={"Authorization": "Bearer finder-token"},
            json={"status": "recovered", "reason": "Returned to student"},
        ).status_code
        == 200
    )

    # Keyword + category + active status excludes private & recovered reports
    r_kw = client.get(
        "/api/v1/items/search?report_type=found&q=dell&category=electronics&status=active",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_kw.status_code == 200
    assert r_kw.json()["count"] == 1
    assert r_kw.json()["items"][0]["item_name"] == "Dell Wireless Mouse"
    assert r_kw.json()["items"][0]["private_details"] is None
    assert r_kw.json()["items"][0]["owner_uid"] is None
    assert "Table 7" not in r_kw.json()["items"][0]["location"]

    # Location + date filter
    r_loc = client.get(
        "/api/v1/items/search?report_type=found&location_query=cafe&date_from=2026-12-09&date_to=2026-12-09",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_loc.status_code == 200
    assert r_loc.json()["count"] == 1

    # Status=recovered filter
    r_rec = client.get(
        "/api/v1/items/search?report_type=found&status=recovered",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_rec.status_code == 200
    assert r_rec.json()["count"] == 1
    assert r_rec.json()["items"][0]["report_id"] == created_ids[0]

    # Pagination across multiple active public reports
    r_page1 = client.get(
        "/api/v1/items/search?report_type=found&status=active&limit=1&sort_order=asc",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_page1.status_code == 200
    assert r_page1.json()["count"] == 1


def test_image_attachment_ownership_public_delivery_and_orphan_cleanup(api_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, fake_mgr = api_env

    # Valid upload by finder
    r_up = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer finder-token"},
        files={"file": ("camera.png", VALID_PNG, "image/png")},
        data={"item_scope": "found"},
    )
    assert r_up.status_code == 201
    finder_img_id = r_up.json()["image_id"]

    # Student CANNOT attach Finder's private image
    r_hijack = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Stolen Image Attempt",
            "category": "electronics",
            "description": "Attempting to attach another user's private image.",
            "location": "Library",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "image_id": finder_img_id,
            "private_traits": "Hidden mark",
        },
    )
    assert r_hijack.status_code == 403

    # Finder attaches their own image to a public active found report
    r_found = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Mirrorless Camera",
            "category": "electronics",
            "description": "Black camera body in padded pouch.",
            "location": "Media Lab — Locker 5",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "image_id": finder_img_id,
            "visibility": "public_summary",
            "private_details": "Battery door chipped",
        },
    )
    assert r_found.status_code == 201
    found_id = r_found.json()["report_id"]

    # Public report response hides image_id for non-owner but sets has_image=True
    r_pub = client.get(
        f"/api/v1/items/found/{found_id}",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_pub.status_code == 200
    assert r_pub.json()["has_image"] is True
    assert r_pub.json()["image_id"] is None

    # Public active report photo is deliverable via signed URL without revealing image_id
    r_img = client.get(
        f"/api/v1/items/found/{found_id}/image",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_img.status_code == 200
    img_payload = r_img.json()
    assert "signed_url" in img_payload
    assert "image_id" not in img_payload

    # Once report is recovered (inactive), non-owner loses image access (403), owner/admin retains it
    assert (
        client.patch(
            f"/api/v1/items/found/{found_id}/status",
            headers={"Authorization": "Bearer finder-token"},
            json={"status": "recovered", "reason": "Returned"},
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/items/found/{found_id}/image",
            headers={"Authorization": "Bearer student-token"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/items/found/{found_id}/image",
            headers={"Authorization": "Bearer finder-token"},
        ).status_code
        == 200
    )

    # Orphan cleanup when report creation fails after image upload
    r_up2 = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer student-token"},
        files={"file": ("orphan.jpg", VALID_JPEG, "image/jpeg")},
        data={"item_scope": "lost"},
    )
    assert r_up2.status_code == 201
    orphan_id = r_up2.json()["image_id"]
    orphan_path = r_up2.json()["storage_path"]
    assert orphan_path in fake_mgr.bucket.blobs

    def fail_write(*args, **kwargs):
        raise ExternalServiceError("Firestore", "Simulated Firestore write failure")

    monkeypatch.setattr(report_service._db, "set_document", fail_write)
    r_fail = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Orphan Test Item",
            "category": "bag",
            "description": "Report write fails so image must be cleaned up.",
            "location": "Quad",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "image_id": orphan_id,
            "private_traits": "Red lining",
        },
    )
    assert r_fail.status_code == 502
    assert orphan_path not in fake_mgr.bucket.blobs
    assert orphan_id not in fake_mgr.db.collections.get("private_images", {})


def test_security_manipulation_timezone_validation_and_admin_moderation(api_env) -> None:
    client, fake_mgr = api_env

    # Invalid timezone rejected (422)
    r_bad_tz = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Bad TZ Item",
            "category": "keys",
            "description": "Testing invalid timezone handling on report intake.",
            "location": "Gate 2",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "event_timezone": "Mars/Olympus",
            "private_traits": "Brass tag",
        },
    )
    assert r_bad_tz.status_code == 422

    # Owner UID or role manipulation in report payload rejected (422)
    r_uid_tamper = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Tampered Owner",
            "category": "keys",
            "description": "Trying to forge owner_uid in report payload.",
            "location": "Gate 2",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "owner_uid": "adm-1",
            "private_traits": "Brass tag",
        },
    )
    assert r_uid_tamper.status_code == 422

    # Expired token -> 401
    assert client.get("/api/v1/items/mine", headers={"Authorization": "Bearer expired-token"}).status_code == 401

    # Admin moderation endpoint requires admin role and logs admin_moderation
    r_created = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Flagged Test Item",
            "category": "other",
            "description": "Item subject to admin moderation test.",
            "location": "North Wing",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "private_details": "Mark on side",
        },
    )
    rep_id = r_created.json()["report_id"]

    assert (
        client.post(
            f"/api/v1/admin/reports/found/{rep_id}/decision",
            headers={"Authorization": "Bearer student-token"},
            json={"decision": "reject", "reason": "Non-admin attempt"},
        ).status_code
        == 403
    )

    r_mod = client.post(
        f"/api/v1/admin/reports/found/{rep_id}/decision",
        headers={"Authorization": "Bearer admin-token"},
        json={"decision": "reject", "reason": "Spam duplicate listing"},
    )
    assert r_mod.status_code == 200
    logs = list(fake_mgr.db.collections.get("security_activity_logs", {}).values())
    assert any(entry.get("event_type") == "admin_moderation" for entry in logs)
