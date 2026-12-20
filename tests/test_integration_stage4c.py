"""[Mocked Firebase Integration Tests] Stage 4C/4D end-to-end tests covering auth, cookies, CSRF, CRUD, search, claims, notifications, and admin RBAC."""

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.config import Settings
from backend.main import create_app
from backend.security import rate_limiter
from backend.services.audit_service import audit_logger
from backend.services.auth_service import auth_service
from backend.services.fraud_service import fraud_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service
from backend.services.storage_service import storage_service
from tests.test_security_stage3 import VALID_JPEG, VALID_PNG, VALID_WEBP, FakeFirebaseManager


@pytest.fixture()
def stage4c_env(monkeypatch: pytest.MonkeyPatch):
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
    fake_mgr.auth.tokens["google-admin-token-001"] = {
        "uid": "adm-g1",
        "email": "google-admin@example.edu",
        "email_verified": True,
        "admin": True,
        "name": "Google Admin",
    }
    fake_mgr.auth.tokens["google-new-token-0001"] = {
        "uid": "stu-g1",
        "email": "google-user@example.edu",
        "email_verified": True,
        "name": "Google User",
    }

    monkeypatch.setattr("backend.auth.firebase_manager", fake_mgr)
    monkeypatch.setattr(auth_service, "_manager", fake_mgr)
    monkeypatch.setattr(storage_service, "_manager", fake_mgr)
    monkeypatch.setattr(workflow_service, "_manager", fake_mgr)
    monkeypatch.setattr(report_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(audit_logger, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_service, "_manager", fake_mgr)

    async def fake_identity_toolkit(endpoint: str, payload: dict[str, Any], api_key: str) -> dict[str, Any]:
        if endpoint == "accounts:signInWithPassword":
            if payload.get("email") == "finder@example.edu" and payload.get("password") == "ValidPass123!":
                return {"idToken": "finder-token", "expiresIn": "3600"}
            if payload.get("email") == "admin@example.edu" and payload.get("password") == "ValidPass123!":
                return {"idToken": "admin-token", "expiresIn": "3600"}
            if payload.get("email") == "student@example.edu" and payload.get("password") == "ValidPass123!":
                return {"idToken": "student-token", "expiresIn": "3600"}
            if payload.get("email") == "student2@example.edu" and payload.get("password") == "ValidPass123!":
                return {"idToken": "student2-token", "expiresIn": "3600"}
        if endpoint == "accounts:sendOobCode":
            return {"email": payload.get("email", "student@example.edu")}
        raise ValueError("Invalid login")

    monkeypatch.setattr(auth_service, "_post_identity_toolkit", fake_identity_toolkit)

    settings = Settings(
        app_env="test",
        firebase_web_api_key="test-web-key",
        rate_limit_requests=300,
        auth_rate_limit_requests=30,
        max_upload_size_mb=5,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, fake_mgr


def _login_cookie(client: TestClient, email: str = "student@example.edu", remember_me: bool = True) -> tuple[str, list[str]]:
    res = client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": "ValidPass123!",
            "use_cookie_session": True,
            "remember_me": remember_me,
        },
    )
    assert res.status_code == 200
    set_cookie_headers = res.headers.get_list("set-cookie")
    return res.json()["csrf_token"], set_cookie_headers


def _create_lost(client: TestClient, csrf: str, **overrides: Any) -> dict[str, Any]:
    payload = {
        "item_name": "White Earbuds Case",
        "category": "electronics",
        "description": "Charging case lost near main auditorium steps.",
        "location": "Main Auditorium — Row 4",
        "event_date": "2026-12-09",
        "event_time": "14:00:00",
        "event_timezone": "Asia/Kolkata",
        "visibility": "public_summary",
        "private_traits": "Tiny green dot inside lid",
        **overrides,
    }
    res = client.post("/api/v1/items/lost", headers={"X-CSRF-Token": csrf}, json=payload)
    assert res.status_code == 201, res.text
    return res.json()


def _create_found(client: TestClient, csrf: str, **overrides: Any) -> dict[str, Any]:
    payload = {
        "item_name": "Blue Denim Jacket",
        "category": "clothing",
        "description": "Medium denim jacket left on library bench.",
        "location": "Central Library — 1st Floor",
        "event_date": "2026-12-09",
        "event_time": "15:00:00",
        "event_timezone": "Asia/Kolkata",
        "visibility": "public_summary",
        "private_details": "Brass pin inside left pocket",
        **overrides,
    }
    res = client.post("/api/v1/items/found", headers={"X-CSRF-Token": csrf}, json=payload)
    assert res.status_code == 201, res.text
    return res.json()


def test_registration_enforces_non_admin_role(stage4c_env) -> None:
    client, _ = stage4c_env
    res = client.post(
        "/api/v1/auth/register",
        json={
            "display_name": "Priya Verma",
            "email": "priya@example.edu",
            "password": "ValidPass123!",
            "role": "finder",
        },
    )
    assert res.status_code == 201
    body = res.json()
    assert body["user"]["role"] == "finder"
    assert body["user"]["email_verified"] is False

    admin_attempt = client.post(
        "/api/v1/auth/register",
        json={
            "display_name": "Rogue Admin",
            "email": "rogue@example.edu",
            "password": "ValidPass123!",
            "role": "admin",
        },
    )
    assert admin_attempt.status_code == 422


def test_login_cookie_attributes_and_remember_me(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf, headers = _login_cookie(client, remember_me=True)
    assert csrf
    session_cookie_hdr = next(h for h in headers if h.startswith("findit_session="))
    csrf_cookie_hdr = next(h for h in headers if h.startswith("findit_csrf="))
    assert "HttpOnly" in session_cookie_hdr
    assert "SameSite=lax" in session_cookie_hdr
    assert "Max-Age=3600" in session_cookie_hdr
    assert "HttpOnly" not in csrf_cookie_hdr

    # Unchecked remember_me issues browser-session cookies without persistent Max-Age
    _, session_only_headers = _login_cookie(client, remember_me=False)
    session_only_hdr = next(h for h in session_only_headers if h.startswith("findit_session="))
    assert "Max-Age=" not in session_only_hdr


def test_production_cookie_requires_secure_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_mgr = FakeFirebaseManager()
    monkeypatch.setattr("backend.auth.firebase_manager", fake_mgr)
    monkeypatch.setattr(auth_service, "_manager", fake_mgr)

    async def fake_it(endpoint: str, payload: dict[str, Any], api_key: str) -> dict[str, Any]:
        return {"idToken": "student-token", "expiresIn": "3600"}

    monkeypatch.setattr(auth_service, "_post_identity_toolkit", fake_it)
    prod_settings = Settings(app_env="production", firebase_web_api_key="prod-key", cors_origins="https://findit.example")
    with TestClient(create_app(prod_settings), base_url="https://findit.example") as prod_client:
        res = prod_client.post(
            "/api/v1/auth/login",
            json={"email": "student@example.edu", "password": "ValidPass123!", "use_cookie_session": True},
        )
        assert res.status_code == 200
        session_hdr = next(h for h in res.headers.get_list("set-cookie") if h.startswith("findit_session="))
        assert "Secure" in session_hdr
        assert "HttpOnly" in session_hdr


def test_google_signin_preserves_server_admin_claim_and_sets_cookie(stage4c_env) -> None:
    client, _ = stage4c_env
    res = client.post(
        "/api/v1/auth/google",
        json={"id_token": "google-admin-token-001", "preferred_role": "student", "use_cookie_session": True},
    )
    assert res.status_code == 200
    assert res.json()["user"]["role"] == "admin"
    assert "findit_session" in client.cookies

    res_new = client.post(
        "/api/v1/auth/google",
        json={"id_token": "google-new-token-0001", "preferred_role": "finder", "use_cookie_session": True},
    )
    assert res_new.status_code == 200
    assert res_new.json()["user"]["role"] == "finder"


def test_session_restoration_and_logout_revocation(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf, _ = _login_cookie(client)

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["uid"] == "stu-1"

    # Cookie-authenticated email verification dispatch works without passing raw token in body
    ver = client.post("/api/v1/auth/verify-email", headers={"X-CSRF-Token": csrf}, json={})
    assert ver.status_code == 200

    logout = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_csrf_validation_across_post_patch_and_delete(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf, _ = _login_cookie(client)
    report = _create_lost(client, csrf)
    rid = report["report_id"]

    # Missing CSRF token -> 403 on POST, PATCH, DELETE
    assert client.post("/api/v1/items/lost", json={"item_name": "Missing"}).status_code == 403
    assert client.patch(f"/api/v1/items/lost/{rid}", json={"location": "New Gate"}).status_code == 403
    assert client.delete(f"/api/v1/items/lost/{rid}").status_code == 403

    # Invalid CSRF token -> 403
    bad_headers = {"X-CSRF-Token": "wrong-csrf-token"}
    assert client.patch(f"/api/v1/items/lost/{rid}", headers=bad_headers, json={"location": "New Gate"}).status_code == 403
    assert client.delete(f"/api/v1/items/lost/{rid}", headers=bad_headers).status_code == 403

    # Valid CSRF token succeeds
    assert client.patch(f"/api/v1/items/lost/{rid}", headers={"X-CSRF-Token": csrf}, json={"location": "New Gate"}).status_code == 200
    assert client.delete(f"/api/v1/items/lost/{rid}", headers={"X-CSRF-Token": csrf}).status_code == 204


def test_lost_and_found_report_creation_and_ownership(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf, _ = _login_cookie(client, "student@example.edu")
    lost = _create_lost(client, csrf)
    assert lost["owner_uid"] == "stu-1"
    assert lost["status"] == "active"

    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    found = _create_found(client, csrf_finder)
    assert found["owner_uid"] == "fnd-1"
    assert found["report_type"] == "found"


def test_image_upload_authorization_and_public_vs_private_delivery(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")

    up = client.post(
        "/api/v1/uploads/image",
        headers={"X-CSRF-Token": csrf_finder},
        files={"file": ("camera.webp", VALID_WEBP, "image/webp")},
        data={"item_scope": "found"},
    )
    assert up.status_code == 201
    img_id = up.json()["image_id"]

    # Another user cannot fetch raw private image or attach finder's image
    csrf_stu, _ = _login_cookie(client, "student@example.edu")
    assert client.get(f"/api/v1/uploads/{img_id}").status_code == 403
    r_hijack = client.post(
        "/api/v1/items/lost",
        headers={"X-CSRF-Token": csrf_stu},
        json={
            "item_name": "Hijack Attempt",
            "category": "bag",
            "description": "Trying to attach another user's private upload.",
            "location": "Quad",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "image_id": img_id,
            "private_traits": "Sticker",
        },
    )
    assert r_hijack.status_code == 403

    # Finder attaches to public active report -> student can view via /items/found/{id}/image
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    pub_found = _create_found(client, csrf_finder, image_id=img_id, visibility="public_summary")
    _login_cookie(client, "student@example.edu")
    r_pub_img = client.get(f"/api/v1/items/found/{pub_found['report_id']}/image")
    assert r_pub_img.status_code == 200
    assert "signed_url" in r_pub_img.json()
    assert "image_id" not in r_pub_img.json()

    # Private report image is denied to non-owners (403)
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    up2 = client.post(
        "/api/v1/uploads/image",
        headers={"X-CSRF-Token": csrf_finder},
        files={"file": ("priv.jpg", VALID_JPEG, "image/jpeg")},
        data={"item_scope": "found"},
    )
    priv_found = _create_found(client, csrf_finder, image_id=up2.json()["image_id"], visibility="private")
    _login_cookie(client, "student@example.edu")
    assert client.get(f"/api/v1/items/found/{priv_found['report_id']}/image").status_code == 403


def test_search_filters_cursor_pagination_and_invalid_cursor(stage4c_env) -> None:
    client, fake_mgr = stage4c_env
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")

    # Seed 4 active public found reports in Library (with staggered timestamps) + 1 private + 1 different location
    base_dt = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    created_ids: list[str] = []
    for idx in range(4):
        rep = _create_found(
            client,
            csrf_finder,
            item_name=f"Library Item {idx}",
            category="electronics",
            location="Central Library — Floor 2",
        )
        fake_mgr.db.collections["found_reports"][rep["report_id"]]["created_at"] = (
            base_dt + timedelta(minutes=idx)
        ).isoformat()
        created_ids.append(rep["report_id"])

    other_loc = _create_found(
        client,
        csrf_finder,
        item_name="Gym Electronics",
        category="electronics",
        location="Sports Complex",
    )
    fake_mgr.db.collections["found_reports"][other_loc["report_id"]]["created_at"] = (
        base_dt + timedelta(minutes=10)
    ).isoformat()

    priv = _create_found(
        client,
        csrf_finder,
        item_name="Library Private Secret",
        category="electronics",
        location="Central Library",
        visibility="private",
    )

    _login_cookie(client, "student@example.edu")

    # Paginate location_query="library" with limit=2 across pages without skips or duplicates
    p1 = client.get("/api/v1/items/search?report_type=found&location_query=library&limit=2&sort_order=asc")
    assert p1.status_code == 200
    d1 = p1.json()
    assert d1["count"] == 2
    assert d1["next_cursor"] is not None

    p2 = client.get(
        f"/api/v1/items/search?report_type=found&location_query=library&limit=2&sort_order=asc&cursor={d1['next_cursor']}"
    )
    assert p2.status_code == 200
    d2 = p2.json()
    assert d2["count"] == 2
    ids_p1 = [i["report_id"] for i in d1["items"]]
    ids_p2 = [i["report_id"] for i in d2["items"]]
    assert set(ids_p1).isdisjoint(set(ids_p2))
    assert set(ids_p1 + ids_p2) == set(created_ids)
    assert priv["report_id"] not in set(ids_p1 + ids_p2)

    # Empty result state
    empty = client.get("/api/v1/items/search?report_type=found&q=nonexistenttokenxyz")
    assert empty.status_code == 200
    assert empty.json()["count"] == 0
    assert empty.json()["next_cursor"] is None

    # Nonexistent cursor -> 400
    assert client.get("/api/v1/items/search?report_type=found&cursor=DOES_NOT_EXIST").status_code == 400
    # Private report ID probed as cursor -> 400
    assert client.get(f"/api/v1/items/search?report_type=found&cursor={priv['report_id']}").status_code == 400


def test_private_report_access_edit_status_and_http_204_delete(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf_stu1, _ = _login_cookie(client, "student@example.edu")
    priv = _create_lost(client, csrf_stu1, visibility="private")
    rid = priv["report_id"]

    # Another user cannot read, edit, change status, or delete
    csrf_stu2, _ = _login_cookie(client, "student2@example.edu")
    assert client.get(f"/api/v1/items/lost/{rid}").status_code == 403
    assert client.patch(f"/api/v1/items/lost/{rid}", headers={"X-CSRF-Token": csrf_stu2}, json={"location": "Other"}).status_code == 403
    assert (
        client.patch(
            f"/api/v1/items/lost/{rid}/status",
            headers={"X-CSRF-Token": csrf_stu2},
            json={"status": "recovered"},
        ).status_code
        == 403
    )
    assert client.delete(f"/api/v1/items/lost/{rid}", headers={"X-CSRF-Token": csrf_stu2}).status_code == 403

    # Owner edits & transitions active -> recovered -> closed; closed -> active fails (422)
    csrf_stu1, _ = _login_cookie(client, "student@example.edu")
    assert client.patch(f"/api/v1/items/lost/{rid}", headers={"X-CSRF-Token": csrf_stu1}, json={"location": "Updated Hall"}).status_code == 200
    assert (
        client.patch(
            f"/api/v1/items/lost/{rid}/status",
            headers={"X-CSRF-Token": csrf_stu1},
            json={"status": "recovered", "reason": "Returned"},
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/items/lost/{rid}/status",
            headers={"X-CSRF-Token": csrf_stu1},
            json={"status": "closed", "reason": "Verified complete"},
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/items/lost/{rid}/status",
            headers={"X-CSRF-Token": csrf_stu1},
            json={"status": "active", "reason": "Cannot reopen"},
        ).status_code
        == 422
    )

    # HTTP 204 delete returns empty body
    r_del = client.delete(f"/api/v1/items/lost/{rid}", headers={"X-CSRF-Token": csrf_stu1})
    assert r_del.status_code == 204
    assert r_del.content == b""


def test_claims_notifications_persistence_and_permissions(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    found = _create_found(client, csrf_finder)
    priv_found = _create_found(client, csrf_finder, item_name="Private Envelope", visibility="private")

    # Finder cannot claim own report
    r_self_claim = client.post(
        "/api/v1/claims",
        headers={"X-CSRF-Token": csrf_finder},
        json={"found_report_id": found["report_id"], "statement": "I found this item and want to claim it myself."},
    )
    assert r_self_claim.status_code == 400

    # Student cannot claim a private found report
    csrf_stu, _ = _login_cookie(client, "student@example.edu")
    r_priv_claim = client.post(
        "/api/v1/claims",
        headers={"X-CSRF-Token": csrf_stu},
        json={"found_report_id": priv_found["report_id"], "statement": "Trying to claim a private report."},
    )
    assert r_priv_claim.status_code == 403

    # Valid claim creates notification for finder
    r_claim = client.post(
        "/api/v1/claims",
        headers={"X-CSRF-Token": csrf_stu},
        json={"found_report_id": found["report_id"], "statement": "I lost my denim jacket with a brass pin in the pocket."},
    )
    assert r_claim.status_code == 201
    claim_id = r_claim.json()["id"]

    # Duplicate active claim rejected (409)
    r_dup = client.post(
        "/api/v1/claims",
        headers={"X-CSRF-Token": csrf_stu},
        json={"found_report_id": found["report_id"], "statement": "Submitting a second duplicate claim on the same report."},
    )
    assert r_dup.status_code == 409

    # Claimant sees claim in /claims/mine and submits verification attempt
    my_claims = client.get("/api/v1/claims/mine")
    assert my_claims.status_code == 200
    assert any(c["id"] == claim_id for c in my_claims.json())

    r_ver = client.post(
        f"/api/v1/claims/{claim_id}/verify",
        headers={"X-CSRF-Token": csrf_stu},
        json={"answer": "Brass lotus pin inside left inner pocket"},
    )
    assert r_ver.status_code == 200

    # Finder lists notifications & marks notification read; other student cannot mark finder's notification read (403)
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    notifs = client.get("/api/v1/notifications").json()
    assert len(notifs) >= 1
    nid = notifs[0]["id"]

    csrf_stu, _ = _login_cookie(client, "student@example.edu")
    assert client.patch(f"/api/v1/notifications/{nid}/read", headers={"X-CSRF-Token": csrf_stu}).status_code == 403

    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    r_read = client.patch(f"/api/v1/notifications/{nid}/read", headers={"X-CSRF-Token": csrf_finder})
    assert r_read.status_code == 200
    assert r_read.json()["read"] is True


def test_admin_access_non_admin_denial_and_self_role_guard(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf_finder, _ = _login_cookie(client, "finder@example.edu")
    found = _create_found(client, csrf_finder)

    # Non-admin denied across all admin routes
    csrf_stu, _ = _login_cookie(client, "student@example.edu")
    assert client.get("/api/v1/admin/reports").status_code == 403
    assert client.get("/api/v1/admin/claims").status_code == 403
    assert client.get("/api/v1/admin/security-alerts").status_code == 403
    assert client.get("/api/v1/admin/users").status_code == 403
    assert (
        client.patch(
            "/api/v1/admin/users/stu-1/role",
            headers={"X-CSRF-Token": csrf_stu},
            json={"role": "admin", "reason": "Self-escalation attempt"},
        ).status_code
        == 403
    )

    # Admin can list/moderate reports (flag_suspicious creates security alert & owner notification)
    csrf_adm, _ = _login_cookie(client, "admin@example.edu")
    assert client.get("/api/v1/admin/reports").status_code == 200
    r_flag = client.post(
        f"/api/v1/admin/reports/found/{found['report_id']}/decision",
        headers={"X-CSRF-Token": csrf_adm},
        json={"decision": "flag_suspicious", "reason": "Needs human check"},
    )
    assert r_flag.status_code == 200
    alerts = client.get("/api/v1/admin/security-alerts").json()
    assert any(a["alert_type"] == "suspicious_report_flagged" for a in alerts)

    # Admin cannot modify their own role via API (400)
    assert (
        client.patch(
            "/api/v1/admin/users/adm-1/role",
            headers={"X-CSRF-Token": csrf_adm},
            json={"role": "student", "reason": "Self-demotion check"},
        ).status_code
        == 400
    )


def test_api_validation_and_error_handling_do_not_expose_traces(stage4c_env) -> None:
    client, _ = stage4c_env
    csrf, _ = _login_cookie(client)
    res = client.post(
        "/api/v1/items/lost",
        headers={"X-CSRF-Token": csrf},
        json={"item_name": "X"},
    )
    assert res.status_code == 422
    err = res.json()["error"]
    assert err["code"] == "request_validation_error"
    assert "Traceback" not in str(res.text)
