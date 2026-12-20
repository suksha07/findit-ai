"""Comprehensive Stage 3 security, Firebase RBAC, upload, rate-limit, and fraud protection tests."""

from dataclasses import dataclass, field
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.config import Settings
from backend.main import create_app
from backend.security import EICAR_SIGNATURE, rate_limiter
from backend.services.audit_service import audit_logger, redact_sensitive_fields
from backend.services.auth_service import auth_service
from backend.services.fraud_service import fraud_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service
from backend.services.storage_service import storage_service

VALID_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
VALID_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
VALID_WEBP = b"RIFF\x24\x00\x00\x00WEBP" + b"\x00" * 32


class FakeDocSnapshot:
    def __init__(self, doc_id: str, data: dict[str, Any] | None) -> None:
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self) -> dict[str, Any] | None:
        return dict(self._data) if self._data is not None else None


class FakeDocRef:
    def __init__(self, store: dict[str, dict[str, Any]], doc_id: str) -> None:
        self._store = store
        self._id = doc_id

    def set(self, data: dict[str, Any], merge: bool = False) -> None:
        if merge and self._id in self._store:
            self._store[self._id].update(data)
        else:
            self._store[self._id] = dict(data)

    def update(self, data: dict[str, Any]) -> None:
        self._store.setdefault(self._id, {}).update(data)

    def get(self) -> FakeDocSnapshot:
        return FakeDocSnapshot(self._id, self._store.get(self._id))

    def delete(self) -> None:
        self._store.pop(self._id, None)


class FakeQuery:
    def __init__(self, docs: list[FakeDocSnapshot]) -> None:
        self._docs = docs

    def where(self, field_name: str, op: str, value: Any) -> "FakeQuery":
        if op == "==":
            filtered = [d for d in self._docs if (d.to_dict() or {}).get(field_name) == value]
            return FakeQuery(filtered)
        if op == "array_contains":
            filtered = [d for d in self._docs if value in ((d.to_dict() or {}).get(field_name) or [])]
            return FakeQuery(filtered)
        if op == ">=":
            filtered = [d for d in self._docs if str((d.to_dict() or {}).get(field_name, "")) >= str(value)]
            return FakeQuery(filtered)
        if op == "<=":
            filtered = [d for d in self._docs if str((d.to_dict() or {}).get(field_name, "")) <= str(value)]
            return FakeQuery(filtered)
        return self

    def order_by(self, field_name: str, direction: str = "ASCENDING") -> "FakeQuery":
        desc = direction.upper() == "DESCENDING"
        sorted_docs = sorted(
            self._docs,
            key=lambda d: (str((d.to_dict() or {}).get(field_name, "")), d.id),
            reverse=desc,
        )
        return FakeQuery(sorted_docs)

    def start_after(self, snapshot: FakeDocSnapshot) -> "FakeQuery":
        for idx, doc in enumerate(self._docs):
            if doc.id == snapshot.id:
                return FakeQuery(self._docs[idx + 1 :])
        return self

    def limit(self, count: int) -> "FakeQuery":
        return FakeQuery(self._docs[:count])

    def stream(self):
        return iter(self._docs)


class FakeCollection:
    def __init__(self, store: dict[str, dict[str, Any]]) -> None:
        self._store = store

    def document(self, doc_id: str) -> FakeDocRef:
        return FakeDocRef(self._store, doc_id)

    def add(self, data: dict[str, Any]) -> tuple[None, FakeDocRef]:
        doc_id = f"auto_{len(self._store) + 1}"
        ref = FakeDocRef(self._store, doc_id)
        ref.set(data)
        return None, ref

    def where(self, field_name: str, op: str, value: Any) -> FakeQuery:
        return self._as_query().where(field_name, op, value)

    def limit(self, count: int) -> FakeQuery:
        return self._as_query().limit(count)

    def stream(self):
        return self._as_query().stream()

    def _as_query(self) -> FakeQuery:
        return FakeQuery([FakeDocSnapshot(k, v) for k, v in self._store.items()])


class FakeFirestore:
    def __init__(self) -> None:
        self.collections: dict[str, dict[str, dict[str, Any]]] = {}

    def collection(self, name: str) -> FakeCollection:
        return FakeCollection(self.collections.setdefault(name, {}))


class FakeBlob:
    def __init__(self, storage_map: dict[str, tuple[bytes, str]], path: str) -> None:
        self._storage_map = storage_map
        self._path = path

    def upload_from_string(self, content: bytes, content_type: str = "") -> None:
        self._storage_map[self._path] = (content, content_type)

    def generate_signed_url(self, **kwargs: Any) -> str:
        return f"https://storage.googleapis.com/private-signed/{self._path}?expires=300"

    def delete(self) -> None:
        self._storage_map.pop(self._path, None)


class FakeBucket:
    def __init__(self) -> None:
        self.blobs: dict[str, tuple[bytes, str]] = {}

    def blob(self, path: str) -> FakeBlob:
        return FakeBlob(self.blobs, path)


@dataclass
class FakeUserRecord:
    uid: str
    email: str
    display_name: str
    email_verified: bool = False
    custom_claims: dict[str, Any] = field(default_factory=dict)


class FakeFirebaseAuth:
    def __init__(self) -> None:
        self.users: dict[str, FakeUserRecord] = {}
        self.revoked_uids: set[str] = set()
        self.tokens: dict[str, dict[str, Any]] = {
            "student-token": {
                "uid": "stu-1",
                "email": "student@example.edu",
                "email_verified": True,
                "role": "student",
                "name": "Student One",
            },
            "unverified-token": {
                "uid": "stu-unverified",
                "email": "unverified@example.edu",
                "email_verified": False,
                "role": "student",
                "name": "Unverified Student",
            },
            "finder-token": {
                "uid": "fnd-1",
                "email": "finder@example.edu",
                "email_verified": True,
                "role": "finder",
                "name": "Finder One",
            },
            "admin-token": {
                "uid": "adm-1",
                "email": "admin@example.edu",
                "email_verified": True,
                "role": "admin",
                "name": "Admin One",
            },
            "expired-token": {"__error__": "ExpiredIdTokenError"},
            "revoked-token": {"__error__": "RevokedIdTokenError"},
        }

    def verify_id_token(self, token: str, check_revoked: bool = False) -> dict[str, Any]:
        payload = self.tokens.get(token)
        if not payload:
            raise ValueError("Invalid token")
        if payload.get("__error__") == "ExpiredIdTokenError":
            raise TimeoutError("Token expired")
        if payload.get("__error__") == "RevokedIdTokenError":
            raise PermissionError("Token revoked")
        if check_revoked and payload["uid"] in self.revoked_uids:
            raise PermissionError("Token revoked")
        return payload

    def create_user(self, *, email: str, password: str, display_name: str, email_verified: bool = False) -> FakeUserRecord:
        uid = f"uid-{len(self.users) + 1}"
        rec = FakeUserRecord(uid=uid, email=email, display_name=display_name, email_verified=email_verified)
        self.users[uid] = rec
        return rec

    def get_user(self, uid: str) -> FakeUserRecord:
        if uid not in self.users:
            raise KeyError(uid)
        return self.users[uid]

    def set_custom_user_claims(self, uid: str, claims: dict[str, Any]) -> None:
        if uid in self.users:
            self.users[uid].custom_claims = claims

    def generate_email_verification_link(self, email: str) -> str:
        return f"https://example.test/verify?email={email}"

    def generate_password_reset_link(self, email: str) -> str:
        return f"https://example.test/reset?email={email}"

    def revoke_refresh_tokens(self, uid: str) -> None:
        self.revoked_uids.add(uid)


class FakeFirebaseManager:
    def __init__(self) -> None:
        self.auth = FakeFirebaseAuth()
        self.db = FakeFirestore()
        self.bucket = FakeBucket()

    def get_auth(self) -> FakeFirebaseAuth:
        return self.auth

    def get_firestore(self) -> FakeFirestore:
        return self.db

    def get_storage_bucket(self) -> FakeBucket:
        return self.bucket


@pytest.fixture()
def secured_env(monkeypatch: pytest.MonkeyPatch):
    rate_limiter.reset()
    fraud_service.reset()

    fake_mgr = FakeFirebaseManager()
    monkeypatch.setattr("backend.auth.firebase_manager", fake_mgr)
    monkeypatch.setattr(auth_service, "_manager", fake_mgr)
    monkeypatch.setattr(storage_service, "_manager", fake_mgr)
    monkeypatch.setattr(workflow_service, "_manager", fake_mgr)
    monkeypatch.setattr(report_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(audit_logger, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_service, "_manager", fake_mgr)

    settings = Settings(
        app_env="test",
        firebase_web_api_key="test-web-key",
        auth_rate_limit_requests=4,
        auth_rate_limit_window_seconds=60,
        rate_limit_requests=60,
        max_upload_size_mb=5,
        max_request_size_mb=6,
        max_verification_attempts=3,
        failed_login_alert_threshold=3,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, fake_mgr


def test_unauthorized_and_invalid_tokens(secured_env) -> None:
    client, _ = secured_env

    # Missing Bearer token
    r_missing = client.get("/api/v1/auth/me")
    assert r_missing.status_code == 401

    # Invalid token
    r_invalid = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer bogus-token"})
    assert r_invalid.status_code == 401

    # Expired token
    r_expired = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer expired-token"})
    assert r_expired.status_code == 401
    assert "expired" in r_expired.json()["error"]["message"].lower()

    # Revoked token
    r_revoked = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer revoked-token"})
    assert r_revoked.status_code == 401
    assert "revoked" in r_revoked.json()["error"]["message"].lower()

    # Unverified email blocked on protected write route
    r_unverified = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer unverified-token"},
        json={
            "title": "Laptop Charger",
            "category": "electronics",
            "description": "Black USB-C 65W charger left in seminar hall.",
            "location": "Room 302",
            "event_time": "2026-12-09T10:00:00Z",
            "private_traits": "Initials engraved near prong",
        },
    )
    assert r_unverified.status_code == 403


def test_rbac_permissions_and_logout_revocation(secured_env) -> None:
    client, fake_mgr = secured_env

    # Self-registration as admin is forbidden by strict schema
    r_self_admin = client.post(
        "/api/v1/auth/register",
        json={
            "display_name": "Attacker",
            "email": "attacker@example.edu",
            "password": "StrongPassword123!",
            "role": "admin",
        },
    )
    assert r_self_admin.status_code == 422

    # Valid registration logs activity without storing password
    r_reg = client.post(
        "/api/v1/auth/register",
        json={
            "display_name": "Maya Student",
            "email": "maya@example.edu",
            "password": "StrongPassword123!",
            "role": "student",
        },
    )
    assert r_reg.status_code == 201
    assert r_reg.json()["user"]["role"] == "student"

    # Student cannot access Admin or Finder-only recovery coordination
    assert client.get("/api/v1/admin/users", headers={"Authorization": "Bearer student-token"}).status_code == 403
    assert (
        client.post(
            "/api/v1/recovery/clm-1/respond",
            headers={"Authorization": "Bearer student-token"},
            json={"action": "confirm_handoff_window", "safe_location": "Library Front Desk"},
        ).status_code
        == 403
    )

    # Finder can also report lost items (Stage 4B unified report policy),
    # while still barred from Admin endpoints and Student cannot access Admin
    r_finder_lost = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "title": "Test Item",
            "category": "keys",
            "description": "Brass key on blue lanyard near north gate.",
            "location": "North Gate",
            "event_time": "2026-12-09T10:00:00Z",
            "private_traits": "Two brass keys",
        },
    )
    assert r_finder_lost.status_code == 201
    assert client.get("/api/v1/admin/security-alerts", headers={"Authorization": "Bearer finder-token"}).status_code == 403

    # Admin can access admin logs and update roles
    assert client.get("/api/v1/admin/activity-logs", headers={"Authorization": "Bearer admin-token"}).status_code == 200
    target_uid = r_reg.json()["user"]["uid"]
    r_role = client.patch(
        f"/api/v1/admin/users/{target_uid}/role",
        headers={"Authorization": "Bearer admin-token"},
        json={"role": "finder", "reason": "Verified campus staff volunteer"},
    )
    assert r_role.status_code == 200
    assert r_role.json()["role"] == "finder"

    # Logout revokes refresh tokens; subsequent requests with that UID are rejected
    r_logout = client.post("/api/v1/auth/logout", headers={"Authorization": "Bearer student-token"})
    assert r_logout.status_code == 200
    assert "stu-1" in fake_mgr.auth.revoked_uids
    assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer student-token"}).status_code == 401


def test_cookie_csrf_protection(secured_env) -> None:
    client, _ = secured_env
    # Cookie-authenticated mutating request without X-CSRF-Token must fail
    client.cookies.set("findit_session", "student-token")
    client.cookies.set("findit_csrf", "csrf-abc")
    res_no_csrf = client.post("/api/v1/auth/logout")
    assert res_no_csrf.status_code == 403

    # Matching X-CSRF-Token succeeds
    res_with_csrf = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "csrf-abc"})
    assert res_with_csrf.status_code == 200


def test_input_validation_and_injection_xss_protection(secured_env) -> None:
    client, _ = secured_env

    # Extra unknown field rejected (mass assignment defense)
    r_extra = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "title": "Silver Watch",
            "category": "jewelry",
            "description": "Analog silver watch with leather strap.",
            "location": "Gym Locker",
            "event_time": "2026-12-09T10:00:00Z",
            "private_traits": "Engraved 2024",
            "owner_uid": "adm-1",
        },
    )
    assert r_extra.status_code == 422

    # NoSQL operator injection rejected
    r_nosql = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "title": "Watch $ne null",
            "category": "jewelry",
            "description": "Analog silver watch with leather strap.",
            "location": "Gym Locker",
            "event_time": "2026-12-09T10:00:00Z",
            "private_traits": "Engraved 2024",
        },
    )
    assert r_nosql.status_code == 422

    # XSS HTML payload is escaped on storage/output
    r_xss = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "title": "<script>alert(1)</script> Watch",
            "category": "jewelry",
            "description": "Analog silver watch with <img onerror=alert(1)> strap.",
            "location": "Gym Locker",
            "event_time": "2026-12-09T10:00:00Z",
            "private_traits": "Engraved 2024",
        },
    )
    assert r_xss.status_code == 201
    assert "<script>" not in r_xss.json()["item_name"]
    assert "&lt;script&gt;" in r_xss.json()["item_name"]


def test_secure_uploads_oversized_spoofed_malware_and_private_acl(secured_env) -> None:
    client, fake_mgr = secured_env

    # Valid PNG upload succeeds with randomized filename and private path
    r_ok = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer finder-token"},
        files={"file": ("my photo.png", VALID_PNG, "image/png")},
        data={"item_scope": "found"},
    )
    assert r_ok.status_code == 201
    body = r_ok.json()
    assert body["visibility"] == "private"
    assert body["storage_path"].startswith("private/found/fnd-1/")
    assert "my photo" not in body["storage_path"]
    assert body["storage_path"].endswith(".png")
    image_id = body["image_id"]

    # Unauthorized student cannot access finder's private image signed URL
    r_denied = client.get(
        f"/api/v1/uploads/{image_id}",
        headers={"Authorization": "Bearer student-token"},
    )
    assert r_denied.status_code == 403

    # Owner finder and Admin can obtain short-lived signed URL
    assert client.get(f"/api/v1/uploads/{image_id}", headers={"Authorization": "Bearer finder-token"}).status_code == 200
    assert client.get(f"/api/v1/uploads/{image_id}", headers={"Authorization": "Bearer admin-token"}).status_code == 200

    # Unsupported extension rejected
    r_ext = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer student-token"},
        files={"file": ("shell.exe", VALID_PNG, "application/octet-stream")},
        data={"item_scope": "lost"},
    )
    assert r_ext.status_code == 422

    # Spoofed PNG (extension + MIME say PNG, bytes are plain text) rejected by magic-byte check
    r_spoof = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer student-token"},
        files={"file": ("fake.png", b"NOT_A_REAL_PNG_FILE_CONTENT", "image/png")},
        data={"item_scope": "lost"},
    )
    assert r_spoof.status_code == 422

    # Polyglot / EICAR malware payload inside valid PNG header rejected
    r_malware = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer student-token"},
        files={"file": ("eicar.png", VALID_PNG + EICAR_SIGNATURE, "image/png")},
        data={"item_scope": "lost"},
    )
    assert r_malware.status_code == 422

    # Oversized upload (> 5 MB) rejected
    oversized = VALID_JPEG + (b"\x00" * (5 * 1024 * 1024 + 64))
    r_big = client.post(
        "/api/v1/uploads/image",
        headers={"Authorization": "Bearer student-token"},
        files={"file": ("huge.jpg", oversized, "image/jpeg")},
        data={"item_scope": "lost"},
    )
    assert r_big.status_code == 413


def test_rate_limiting_fraud_attempt_limits_and_audit_redaction(secured_env) -> None:
    client, fake_mgr = secured_env

    # Excessive requests to password-reset hit 429 rate limit
    for _ in range(4):
        r = client.post("/api/v1/auth/password-reset", json={"email": "user@example.edu"})
        assert r.status_code == 200
    r_limited = client.post("/api/v1/auth/password-reset", json={"email": "user@example.edu"})
    assert r_limited.status_code == 429
    assert "Retry-After" in r_limited.headers

    # Seed a found report & claim, then exceed max_verification_attempts=3
    r_found = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "title": "Black Headphones",
            "category": "electronics",
            "description": "Over-ear headphones found at library desk.",
            "location": "Library",
            "event_time": "2026-12-09T09:00:00Z",
            "private_details": "Gold star inside left pad",
        },
    )
    assert r_found.status_code == 201
    found_id = r_found.json()["report_id"]

    r_claim = client.post(
        "/api/v1/claims",
        headers={"Authorization": "Bearer student-token"},
        json={
            "found_report_id": found_id,
            "statement": "I lost my black headphones at the library this morning.",
        },
    )
    assert r_claim.status_code == 201
    claim_id = r_claim.json()["id"]

    for _ in range(3):
        r_try = client.post(
            f"/api/v1/claims/{claim_id}/verify",
            headers={"Authorization": "Bearer student-token"},
            json={"answer": "Super secret ownership clue 123"},
        )
        assert r_try.status_code == 200

    r_blocked = client.post(
        f"/api/v1/claims/{claim_id}/verify",
        headers={"Authorization": "Bearer student-token"},
        json={"answer": "Fourth attempt"},
    )
    assert r_blocked.status_code == 429

    # Admin security alert was created with requires_human_review=True and auto_ban_applied=False
    alerts = client.get("/api/v1/admin/security-alerts", headers={"Authorization": "Bearer admin-token"}).json()
    assert len(alerts) >= 1
    assert alerts[0]["requires_human_review"] is True
    assert alerts[0]["auto_ban_applied"] is False

    # Audit log redaction strips sensitive keys
    redacted = redact_sensitive_fields(
        {"password": "pw", "id_token": "tok", "answer": "secret", "role": "student"}
    )
    assert redacted["password"] == "[REDACTED]"
    assert redacted["id_token"] == "[REDACTED]"
    assert redacted["answer"] == "[REDACTED]"
    assert redacted["role"] == "student"
