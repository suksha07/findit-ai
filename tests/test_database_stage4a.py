"""Stage 4A tests for Cloud Firestore integration, strict report models, CRUD, ownership, status, and privacy."""

from datetime import date, timedelta

from fastapi.testclient import TestClient
import pytest

from backend.config import Settings
from backend.database import FirestoreDatabase
from backend.errors import ConfigurationError
from backend.firebase import FirebaseManager
from backend.main import create_app
from backend.security import rate_limiter
from backend.services.audit_service import audit_logger
from backend.services.fraud_service import fraud_service
from backend.services.report_service import report_service
from tests.test_security_stage3 import FakeFirebaseManager


@pytest.fixture()
def db_env(monkeypatch: pytest.MonkeyPatch):
    rate_limiter.reset()
    fraud_service.reset()

    fake_mgr = FakeFirebaseManager()
    # Add a second student token for cross-user ownership/privacy tests
    fake_mgr.auth.tokens["student2-token"] = {
        "uid": "stu-2",
        "email": "student2@example.edu",
        "email_verified": True,
        "role": "student",
        "name": "Student Two",
    }

    monkeypatch.setattr("backend.auth.firebase_manager", fake_mgr)
    monkeypatch.setattr(report_service._db, "_manager", fake_mgr)
    monkeypatch.setattr("backend.services.storage_service.storage_service._manager", fake_mgr)
    monkeypatch.setattr(audit_logger, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_service, "_manager", fake_mgr)

    app = create_app(Settings(app_env="test"))
    with TestClient(app) as client:
        yield client, fake_mgr


def test_missing_firebase_configuration_raises_error() -> None:
    unconfigured_settings = Settings(
        app_env="test",
        firebase_project_id="",
        firebase_credentials_path="",
        firestore_emulator_host="",
    )
    mgr = FirebaseManager(settings=unconfigured_settings)
    db = FirestoreDatabase(manager=mgr)

    status = mgr.status()
    assert status.configured is False
    assert status.initialized is False

    with pytest.raises(ConfigurationError):
        _ = db.client


def test_firestore_emulator_configuration_status() -> None:
    emu_settings = Settings(
        app_env="test",
        firebase_project_id="findit-demo-emu",
        firestore_emulator_host="127.0.0.1:8080",
    )
    mgr = FirebaseManager(settings=emu_settings)
    status = mgr.status()
    assert status.configured is True
    assert status.emulator_mode is True
    assert status.project_id == "findit-demo-emu"


def test_create_read_update_delete_and_pagination(db_env) -> None:
    client, fake_mgr = db_env
    fake_mgr.db.collection("private_images").document("img_abc123").set(
        {"image_id": "img_abc123", "owner_uid": "stu-1", "storage_path": "private/lost/stu-1/a.png"}
    )

    # Create lost report owned by stu-1
    r_create = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Graphite Tablet Stylus",
            "category": "electronics",
            "description": "Matte gray magnetic stylus lost after morning lecture.",
            "location": "Engineering Hall — Room 204, Seat 12",
            "event_date": "2026-12-09",
            "event_time": "10:30:00",
            "image_id": "img_abc123",
            "private_traits": "Tiny blue paint chip near eraser tip",
        },
    )
    assert r_create.status_code == 201
    created = r_create.json()
    report_id = created["report_id"]
    assert created["owner_uid"] == "stu-1"
    assert created["status"] == "active"
    assert created["private_traits"] == "Tiny blue paint chip near eraser tip"
    assert created["image_id"] == "img_abc123"
    assert created["event_date"] == "2026-12-09"
    assert created["event_time"] == "10:30:00"

    # Owner can read full details
    r_owner_get = client.get(
        f"/api/v1/items/lost/{report_id}",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_owner_get.status_code == 200
    assert r_owner_get.json()["private_traits"] == "Tiny blue paint chip near eraser tip"

    # Owner can update description
    r_update = client.patch(
        f"/api/v1/items/lost/{report_id}",
        headers={"Authorization": "Bearer student-token"},
        json={"description": "Updated description: matte gray magnetic stylus with replacement nib."},
    )
    assert r_update.status_code == 200
    assert "replacement nib" in r_update.json()["description"]

    # Create two more lost reports to verify /items/mine pagination
    for idx in range(2):
        res = client.post(
            "/api/v1/items/lost",
            headers={"Authorization": "Bearer student-token"},
            json={
                "item_name": f"Canvas Pouch #{idx}",
                "category": "bag",
                "description": "Small zippered canvas pouch containing adapters.",
                "location": "Main Cafe",
                "event_date": "2026-12-08",
                "event_time": "14:00:00",
                "private_traits": f"Sticker #{idx} inside",
            },
        )
        assert res.status_code == 201

    r_mine = client.get(
        "/api/v1/items/mine?report_type=lost&limit=2",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_mine.status_code == 200
    assert r_mine.json()["count"] == 2
    assert r_mine.json()["next_cursor"] is not None

    # Owner can delete their report (204 No Content)
    r_del = client.delete(
        f"/api/v1/items/lost/{report_id}",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_del.status_code == 204

    # Subsequent read returns 404
    assert (
        client.get(
            f"/api/v1/items/lost/{report_id}",
            headers={"Authorization": "Bearer student-token"},
        ).status_code
        == 404
    )


def test_invalid_report_data_and_future_dates(db_env) -> None:
    client, _ = db_env

    future_date = (date.today() + timedelta(days=5)).isoformat()
    r_future = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Future Wallet",
            "category": "wallet_id",
            "description": "Leather wallet with transit card inside.",
            "location": "North Station",
            "event_date": future_date,
            "event_time": "10:00:00",
            "private_traits": "Card ending 1122",
        },
    )
    assert r_future.status_code == 422

    # Invalid category
    r_cat = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Mystery Object",
            "category": "spaceship",
            "description": "Valid length description for invalid category check.",
            "location": "Library",
            "event_date": "2026-12-08",
            "event_time": "09:00:00",
            "private_traits": "Hidden serial number",
        },
    )
    assert r_cat.status_code == 422

    # Short item_name (<2) and blank location
    r_short = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "A",
            "category": "keys",
            "description": "Found key ring near building entrance.",
            "location": "   ",
            "event_date": "2026-12-08",
            "event_time": "09:00:00",
            "private_details": "Two silver keys",
        },
    )
    assert r_short.status_code == 422


def test_ownership_validation_privacy_redaction_and_status_transitions(db_env) -> None:
    client, fake_mgr = db_env
    fake_mgr.db.collection("private_images").document("priv_img_999").set(
        {"image_id": "priv_img_999", "owner_uid": "fnd-1", "storage_path": "private/found/fnd-1/p.png"}
    )

    # Finder creates a found report containing contact text & exact desk location
    r_found = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Silver Laptop Stand",
            "category": "accessories",
            "description": "Foldable aluminum stand; call 555-123-4567 or test@example.edu.",
            "location": "Science Library — 3rd Floor, Desk 22",
            "event_date": "2026-12-09",
            "event_time": "11:15:00",
            "image_id": "priv_img_999",
            "private_details": "Scratch shaped like triangle on underside",
        },
    )
    assert r_found.status_code == 201
    found_id = r_found.json()["report_id"]

    # Another student reading or searching gets strictly redacted public view
    r_public = client.get(
        f"/api/v1/items/found/{found_id}",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_public.status_code == 200
    pub_data = r_public.json()
    assert pub_data["owner_uid"] is None
    assert pub_data["image_id"] is None
    assert pub_data["private_details"] is None
    assert pub_data["private_traits"] is None
    assert "555-123-4567" not in pub_data["description"]
    assert "test@example.edu" not in pub_data["description"]
    assert "Desk 22" not in pub_data["location"]

    # Search endpoint returns redacted summary via bounded query
    r_search = client.get(
        "/api/v1/items/search?report_type=found&category=accessories&status=active&limit=10",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_search.status_code == 200
    assert r_search.json()["count"] == 1
    assert r_search.json()["items"][0]["private_details"] is None

    # Non-owner cannot update, change status, or delete Finder's report
    assert (
        client.patch(
            f"/api/v1/items/found/{found_id}/status",
            headers={"Authorization": "Bearer student-token"},
            json={"status": "recovered", "reason": "Unauthorized attempt"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/items/found/{found_id}",
            headers={"Authorization": "Bearer student-token"},
        ).status_code
        == 403
    )

    # Private visibility report cannot be read by non-owners
    r_priv_lost = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Passport Folder",
            "category": "documents",
            "description": "Dark navy passport cover lost near transit gate.",
            "location": "Transit Gate 4",
            "event_date": "2026-12-09",
            "event_time": "08:00:00",
            "visibility": "private",
            "private_traits": "Embossed gold initials",
        },
    )
    assert r_priv_lost.status_code == 201
    priv_id = r_priv_lost.json()["report_id"]

    assert (
        client.get(
            f"/api/v1/items/lost/{priv_id}",
            headers={"Authorization": "Bearer student2-token"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/items/lost/{priv_id}",
            headers={"Authorization": "Bearer admin-token"},
        ).status_code
        == 200
    )

    # Valid status transition: active -> recovered -> closed; invalid: closed -> active
    r_rec = client.patch(
        f"/api/v1/items/found/{found_id}/status",
        headers={"Authorization": "Bearer finder-token"},
        json={"status": "recovered", "reason": "Handed back at security desk"},
    )
    assert r_rec.status_code == 200
    assert r_rec.json()["status"] == "recovered"

    # Invalid revert recovered -> active rejected
    r_revert = client.patch(
        f"/api/v1/items/found/{found_id}/status",
        headers={"Authorization": "Bearer finder-token"},
        json={"status": "active", "reason": "Trying invalid transition"},
    )
    assert r_revert.status_code == 422

    # Valid transition recovered -> closed
    r_closed = client.patch(
        f"/api/v1/items/found/{found_id}/status",
        headers={"Authorization": "Bearer finder-token"},
        json={"status": "closed", "reason": "Finalized"},
    )
    assert r_closed.status_code == 200
    assert r_closed.json()["status"] == "closed"

    # Audit logs recorded status transitions
    logs = list(fake_mgr.db.collections.get("security_activity_logs", {}).values())
    assert any(entry.get("event_type") == "report_status_updated" for entry in logs)
