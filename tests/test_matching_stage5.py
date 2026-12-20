"""Stage 5 AI Smart Matching tests — separated into Pure Unit Tests and Mocked Firebase Integration Tests."""

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi.testclient import TestClient
import pytest

from backend.ai_agents.date_matcher import evaluate_date_match
from backend.ai_agents.image_matcher import evaluate_image_match
from backend.ai_agents.location_matcher import evaluate_location_match
from backend.ai_agents.matching_engine import MatchingEngine
from backend.ai_agents.text_matcher import evaluate_text_match
from backend.config import Settings
from backend.main import create_app
from backend.security import rate_limiter
from backend.services.audit_service import audit_logger
from backend.services.auth_service import auth_service
from backend.services.fraud_service import fraud_service
from backend.services.matching_service import matching_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service
from backend.services.storage_service import storage_service
from tests.test_security_stage3 import VALID_PNG, FakeFirebaseManager


# =============================================================================
# [Pure Unit Tests] Deterministic AI Matching Components (No Firebase / Gemini)
# =============================================================================


@pytest.mark.asyncio
async def test_unit_exact_and_synonym_semantic_text_matching_without_gemini() -> None:
    settings = Settings(app_env="test", gemini_api_key="")
    lost_exact = {
        "item_name": "Sony WH-1000XM5 Headphones",
        "category": "electronics",
        "description": "Matte black noise-cancelling headphones in gray carry case.",
    }
    found_exact = {
        "item_name": "Sony WH-1000XM5 Headphones",
        "category": "electronics",
        "description": "Matte black noise-cancelling headphones inside gray carry case.",
    }
    res_exact = await evaluate_text_match(lost_exact, found_exact, settings=settings)
    assert res_exact.text_similarity >= 0.85
    assert res_exact.category_similarity == 1.0
    assert res_exact.gemini_used is False
    assert res_exact.mode == "deterministic_local"

    # Prompt benchmark: different words with similar meanings
    lost_syn = {
        "item_name": "Samsung Phone",
        "category": "electronics",
        "description": "Black Samsung phone with cracked screen and blue cover.",
    }
    found_syn = {
        "item_name": "Mobile Device",
        "category": "electronics",
        "description": "Dark mobile with damaged display and navy case.",
    }
    res_syn = await evaluate_text_match(lost_syn, found_syn, settings=settings)
    assert res_syn.text_similarity >= 0.65
    assert res_syn.category_similarity == 1.0
    assert any("Shared item attributes" in r for r in res_syn.positive_reasons)


@pytest.mark.asyncio
async def test_unit_category_mismatch_and_brand_conflict() -> None:
    settings = Settings(app_env="test", gemini_api_key="")
    lost = {
        "item_name": "Apple iPhone",
        "category": "electronics",
        "description": "Silver iPhone phone left on table.",
    }
    found = {
        "item_name": "Leather Jacket",
        "category": "clothing",
        "description": "Brown leather winter jacket found in hallway.",
    }
    res = await evaluate_text_match(lost, found, settings=settings)
    assert res.category_similarity == 0.0
    assert res.text_similarity < 0.35
    assert any("Category mismatch" in c for c in res.conflicting_info)


def test_unit_location_text_and_optional_coordinates() -> None:
    # Approximate public text comparison (no coordinates invented)
    res_same = evaluate_location_match(
        {"location": "Central Library — 2nd Floor, Desk 14"},
        {"location": "Central Library — Ground Floor"},
    )
    assert res_same.mode == "text_approximate"
    assert res_same.score == 1.0
    assert "Desk 14" not in res_same.public_lost_location

    res_diff = evaluate_location_match(
        {"location": "North Quad Cafe"},
        {"location": "South Transit Station"},
    )
    assert res_diff.score < 0.30
    assert res_diff.conflict is not None

    # Authorized Haversine distance when coordinates exist
    res_geo = evaluate_location_match(
        {"location": "Library", "latitude": 12.9716, "longitude": 77.5946},
        {"location": "Library Gate", "latitude": 12.9720, "longitude": 77.5948},
    )
    assert res_geo.mode == "coordinates_haversine"
    assert res_geo.score == 1.0


def test_unit_date_matching_and_asia_kolkata_timezone_conversion() -> None:
    # 16:30 Asia/Kolkata == 11:00 UTC -> exact same UTC instant
    lost = {"event_date": "2026-12-09", "event_time": "16:30:00", "event_timezone": "Asia/Kolkata"}
    found_same = {"event_date": "2026-12-09", "event_time": "11:00:00", "event_timezone": "UTC"}
    res_same = evaluate_date_match(lost, found_same)
    assert res_same.score == 1.0
    assert res_same.hours_difference == 0.0

    # Nearby date (2 days apart) remains valid & positive
    found_nearby = {"event_date": "2026-12-11", "event_time": "11:00:00", "event_timezone": "UTC"}
    res_nearby = evaluate_date_match(lost, found_nearby)
    assert 0.65 <= res_nearby.score <= 0.80

    # Far date (>30 days) still gives baseline score + caveat
    found_far = {"event_date": "2027-02-01", "event_time": "11:00:00", "event_timezone": "UTC"}
    res_far = evaluate_date_match(lost, found_far)
    assert res_far.score == 0.05
    assert res_far.conflict is not None


@pytest.mark.asyncio
async def test_unit_missing_images_and_weight_normalization() -> None:
    settings = Settings(app_env="test", gemini_api_key="", google_application_credentials="")
    engine = MatchingEngine(settings=settings)
    lost = {
        "item_name": "Samsung Galaxy Phone",
        "category": "electronics",
        "description": "Black Samsung phone with cracked screen and blue cover.",
        "location": "Central Library — Room 202",
        "event_date": "2026-12-09",
        "event_time": "10:00:00",
        "event_timezone": "UTC",
        "visibility": "public_summary",
        "status": "active",
    }
    found = {
        "item_name": "Dark Mobile",
        "category": "electronics",
        "description": "Dark mobile with damaged display and navy case.",
        "location": "Central Library",
        "event_date": "2026-12-09",
        "event_time": "11:00:00",
        "event_timezone": "UTC",
        "visibility": "public_summary",
        "status": "active",
    }
    ev = await engine.evaluate_pair(lost, found, allow_gemini=False)
    assert ev.image_matching_used is False
    assert ev.score_components["image_similarity"] is None
    assert ev.score_components["image_status"] == "missing_image"
    # Active weights excluding image (0.15) normalize strictly to 1.0
    assert abs(sum(ev.score_components["active_weights"].values()) - 1.0) < 1e-3
    assert ev.overall_score >= 0.70
    assert ev.match_label == "Strong potential match"
    assert ev.algorithm_version == "stage5-v1.0"


@pytest.mark.asyncio
async def test_unit_image_matching_honest_unconfigured_vs_configured_comparator() -> None:
    fake_mgr = FakeFirebaseManager()
    fake_mgr.bucket.blobs["private/lost/stu-1/a.png"] = (VALID_PNG, "image/png")
    fake_mgr.bucket.blobs["private/found/fnd-1/b.png"] = (VALID_PNG, "image/png")
    fake_mgr.db.collection("private_images").document("imgA").set({"storage_path": "private/lost/stu-1/a.png"})
    fake_mgr.db.collection("private_images").document("imgB").set({"storage_path": "private/found/fnd-1/b.png"})

    lost = {"visibility": "public_summary", "status": "active", "image_id": "imgA"}
    found = {"visibility": "public_summary", "status": "active", "image_id": "imgB"}

    # Unconfigured Gemini & Cloud Vision -> explicitly unavailable
    unconf_settings = Settings(app_env="test", gemini_api_key="", google_application_credentials="")
    res_unconf = await evaluate_image_match(lost, found, firebase_mgr=fake_mgr, settings=unconf_settings)
    assert res_unconf.available is False
    assert res_unconf.score is None
    assert res_unconf.status == "model_not_configured"

    # Configured comparator -> uses authorized private image bytes and normalizes 5th component
    async def fake_comparator(img_a: tuple[bytes, str], img_b: tuple[bytes, str]) -> dict[str, Any]:
        assert img_a[1] == "image/png" and img_b[1] == "image/png"
        return {"similarity": 0.92, "reason": "Matching navy phone case visual texture"}

    engine = MatchingEngine(
        settings=unconf_settings,
        firebase_mgr=fake_mgr,
        image_comparator=fake_comparator,
    )
    lost_full = {
        **lost,
        "item_name": "Samsung Phone",
        "category": "electronics",
        "description": "Black Samsung phone with cracked screen and blue cover.",
        "location": "Main Cafe",
        "event_date": "2026-12-09",
        "event_time": "10:00:00",
    }
    found_full = {
        **found,
        "item_name": "Dark Mobile",
        "category": "electronics",
        "description": "Dark mobile with damaged display and navy case.",
        "location": "Main Cafe",
        "event_date": "2026-12-09",
        "event_time": "10:30:00",
    }
    ev = await engine.evaluate_pair(lost_full, found_full, allow_gemini=False)
    assert ev.image_matching_used is True
    assert ev.score_components["image_similarity"] == 0.92
    assert "image" in ev.score_components["active_weights"]
    assert abs(sum(ev.score_components["active_weights"].values()) - 1.0) < 1e-3


# =============================================================================
# [Mocked Firebase Integration Tests] Stage 5 End-to-End Workflows, Privacy & Security
# =============================================================================


@pytest.fixture()
def stage5_env(monkeypatch: pytest.MonkeyPatch):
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
    monkeypatch.setattr(auth_service, "_manager", fake_mgr)
    monkeypatch.setattr(storage_service, "_manager", fake_mgr)
    monkeypatch.setattr(workflow_service, "_manager", fake_mgr)
    monkeypatch.setattr(report_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(matching_service._db, "_manager", fake_mgr)
    monkeypatch.setattr(audit_logger, "_manager", fake_mgr)
    monkeypatch.setattr(fraud_service, "_manager", fake_mgr)

    settings = Settings(
        app_env="test",
        gemini_api_key="",
        google_application_credentials="",
        rate_limit_requests=300,
        auth_rate_limit_requests=30,
        matching_min_score=0.25,
        matching_candidate_limit=25,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        yield client, fake_mgr


def test_matching_workflow_ranking_privacy_and_persistence(stage5_env) -> None:
    client, fake_mgr = stage5_env

    # Finder posts a strong match & a weak unrelated found report & a private found report
    r_strong = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Dark Mobile Device",
            "category": "electronics",
            "description": "Dark mobile with damaged display and navy case found at library.",
            "location": "Central Library — Desk 99",
            "event_date": "2026-12-09",
            "event_time": "16:45:00",
            "event_timezone": "Asia/Kolkata",
            "visibility": "public_summary",
            "private_details": "Wallpaper shows golden retriever",
        },
    )
    assert r_strong.status_code == 201
    strong_found_id = r_strong.json()["report_id"]

    r_weak = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Black Phone Case Only",
            "category": "electronics",
            "description": "Old plastic cover without phone near transit station.",
            "location": "Transit Station",
            "event_date": "2026-11-01",
            "event_time": "09:00:00",
            "visibility": "public_summary",
            "private_details": "Cracked corner sticker",
        },
    )
    assert r_weak.status_code == 201
    weak_found_id = r_weak.json()["report_id"]

    r_priv = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Samsung Phone Private",
            "category": "electronics",
            "description": "Black Samsung phone with cracked screen and blue cover.",
            "location": "Central Library",
            "event_date": "2026-12-09",
            "event_time": "11:00:00",
            "visibility": "private",
            "private_details": "SIM tray missing",
        },
    )
    assert r_priv.status_code == 201
    priv_found_id = r_priv.json()["report_id"]

    # Student creates Lost report -> triggers automatic bounded matching automatically
    r_lost = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Samsung Phone",
            "category": "electronics",
            "description": "Black Samsung phone with cracked screen and blue cover; reach me at 555-888-9999.",
            "location": "Central Library — Room 12",
            "event_date": "2026-12-09",
            "event_time": "16:30:00",
            "event_timezone": "Asia/Kolkata",
            "visibility": "public_summary",
            "private_traits": "Lockscreen pin 2468 secret",
        },
    )
    assert r_lost.status_code == 201
    lost_id = r_lost.json()["report_id"]

    # Student lists matches: ranked highest first, private report excluded, no PII/UID/private clues exposed
    r_list = client.get("/api/v1/matches", headers={"Authorization": "Bearer student-token"})
    assert r_list.status_code == 200
    body = r_list.json()
    assert body["count"] >= 1
    assert body["algorithm_version"] == "stage5-v1.0"
    assert body["gemini_configured"] is False
    assert body["items"][0]["found_report_id"] == strong_found_id
    assert body["items"][0]["match_label"] in {"Strong potential match", "Possible match"}

    raw_json = r_list.text
    assert priv_found_id not in raw_json
    assert "Wallpaper shows golden retriever" not in raw_json
    assert "Lockscreen pin 2468" not in raw_json
    assert "Desk 99" not in raw_json
    assert "Room 12" not in raw_json
    assert "555-888-9999" not in raw_json
    assert "fnd-1" not in raw_json
    assert "stu-1" not in raw_json
    assert weak_found_id != strong_found_id

    # Firestore persistence verified cleanly
    match_id = body["items"][0]["match_id"]
    stored = fake_mgr.db.collections["matches"][match_id]
    assert stored["algorithm_version"] == "stage5-v1.0"
    assert stored["review_status"] == "pending"


def test_match_authorization_duplicate_prevention_review_and_refresh_rate_limit(stage5_env) -> None:
    client, fake_mgr = stage5_env

    f_res = client.post(
        "/api/v1/items/found",
        headers={"Authorization": "Bearer finder-token"},
        json={
            "item_name": "Navy Backpack",
            "category": "bag",
            "description": "Dark navy rucksack left near cafe bench.",
            "location": "North Quad Cafe",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "private_details": "Keyring inside top zip",
        },
    )
    found_id = f_res.json()["report_id"]

    l_res = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Blue Bag",
            "category": "bag",
            "description": "Blue backpack misplaced near cafe entrance.",
            "location": "North Quad Cafe",
            "event_date": "2026-12-09",
            "event_time": "09:30:00",
            "private_traits": "Red notebook inside",
        },
    )
    lost_id = l_res.json()["report_id"]

    matches_res = client.get("/api/v1/matches", headers={"Authorization": "Bearer student-token"})
    assert matches_res.json()["count"] == 1
    match_id = matches_res.json()["items"][0]["match_id"]

    # Uninvolved third user (stu-2) sees 0 matches and gets 403 on match detail & review
    assert client.get("/api/v1/matches", headers={"Authorization": "Bearer student2-token"}).json()["count"] == 0
    assert client.get(f"/api/v1/matches/{match_id}", headers={"Authorization": "Bearer student2-token"}).status_code == 403
    assert (
        client.post(
            f"/api/v1/matches/{match_id}/review",
            headers={"Authorization": "Bearer student2-token"},
            json={"review_status": "dismissed"},
        ).status_code
        == 403
    )

    # Participant reviews suggestion -> updates review_status ONLY (reports remain 'active')
    r_rev = client.post(
        f"/api/v1/matches/{match_id}/review",
        headers={"Authorization": "Bearer student-token"},
        json={"review_status": "dismissed", "reason": "Wrong backpack model"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["review_status"] == "dismissed"
    assert fake_mgr.db.collections["lost_reports"][lost_id]["status"] == "active"
    assert fake_mgr.db.collections["found_reports"][found_id]["status"] == "active"

    # Refresh preserves idempotency (zero duplicate match docs) AND preserves review_status
    r_ref = client.post(
        "/api/v1/matches/refresh",
        headers={"Authorization": "Bearer student-token"},
        json={"report_type": "lost", "report_id": lost_id},
    )
    assert r_ref.status_code == 200
    assert len(fake_mgr.db.collections["matches"]) == 1
    assert fake_mgr.db.collections["matches"][match_id]["review_status"] == "dismissed"

    # Invalid inputs rejected properly
    assert client.get("/api/v1/matches?min_score=1.8", headers={"Authorization": "Bearer student-token"}).status_code == 422
    assert client.get("/api/v1/matches?cursor=BAD_CURSOR", headers={"Authorization": "Bearer student-token"}).status_code == 400
    assert (
        client.post(
            f"/api/v1/matches/{match_id}/review",
            headers={"Authorization": "Bearer student-token"},
            json={"review_status": "approved"},
        ).status_code
        == 422
    )

    # Matching refresh rate limit (limit=10 per 60s -> 1 already used above, 9 more pass, 11th -> 429)
    for _ in range(9):
        ok_r = client.post(
            "/api/v1/matches/refresh",
            headers={"Authorization": "Bearer student-token"},
            json={},
        )
        assert ok_r.status_code == 200
    limited = client.post("/api/v1/matches/refresh", headers={"Authorization": "Bearer student-token"}, json={})
    assert limited.status_code == 429


def test_matching_failure_does_not_block_report_creation(stage5_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = stage5_env

    async def boom(*args, **kwargs):
        raise RuntimeError("Simulated AI matching failure")

    monkeypatch.setattr(matching_service, "generate_matches_for_report", boom)
    res = client.post(
        "/api/v1/items/lost",
        headers={"Authorization": "Bearer student-token"},
        json={
            "item_name": "Kindle Oasis",
            "category": "electronics",
            "description": "Charcoal e-reader lost in auditorium.",
            "location": "Main Auditorium",
            "event_date": "2026-12-09",
            "event_time": "10:00:00",
            "private_traits": "Magnetic origami case",
        },
    )
    assert res.status_code == 201


@pytest.mark.asyncio
async def test_unit_category_not_double_counted_in_text_similarity() -> None:
    settings = Settings(app_env="test", gemini_api_key="")
    lost = {
        "item_name": "Leather Travel Bag",
        "category": "bag",
        "description": "Brown leather travel bag with silver zipper.",
    }
    found_same_cat = {
        "item_name": "Brown Satchel",
        "category": "bag",
        "description": "Brown leather satchel bag with silver zipper.",
    }
    found_diff_cat = {
        **found_same_cat,
        "category": "electronics",
    }
    res_same = await evaluate_text_match(lost, found_same_cat, settings=settings)
    res_diff = await evaluate_text_match(lost, found_diff_cat, settings=settings)
    assert res_same.text_similarity == res_diff.text_similarity
    assert res_same.category_similarity == 1.0
    assert res_diff.category_similarity == 0.0


def test_match_pagination_lost_and_found_shared_timestamps_and_per_user_rate_limit(stage5_env) -> None:
    client, fake_mgr = stage5_env
    shared_ts = "2026-12-09T12:00:00+00:00"
    seeded_ids: list[str] = []

    # Seed 5 matches sharing the exact same timestamp where stu-1 appears as lost owner,
    # found owner, and both (to confirm zero duplicates and zero skipped records).
    for idx in range(5):
        mid = f"MTH-LOST-{idx:02d}__FOUND-{idx:02d}"
        is_both = idx == 2
        is_found_side = idx in (1, 3)
        lost_uid = "stu-1" if (is_both or not is_found_side) else "stu-other"
        found_uid = "stu-1" if (is_both or is_found_side) else "fnd-other"
        fake_mgr.db.collection("matches").document(mid).set(
            {
                "match_id": mid,
                "lost_report_id": f"LOST-{idx:02d}",
                "found_report_id": f"FOUND-{idx:02d}",
                "lost_owner_uid": lost_uid,
                "found_owner_uid": found_uid,
                "participant_uids": sorted({lost_uid, found_uid}),
                "lost_summary": {
                    "report_id": f"LOST-{idx:02d}",
                    "item_name": f"Item {idx}",
                    "category": "bag",
                    "description": "Lost travel bag summary",
                    "location": "Library",
                    "event_date": "2026-12-09",
                    "event_timezone": "UTC",
                    "status": "active",
                    "has_image": False,
                },
                "found_summary": {
                    "report_id": f"FOUND-{idx:02d}",
                    "item_name": f"Found {idx}",
                    "category": "bag",
                    "description": "Found travel bag summary",
                    "location": "Library",
                    "event_date": "2026-12-09",
                    "event_timezone": "UTC",
                    "status": "active",
                    "has_image": False,
                },
                "overall_score": round(0.9 - idx * 0.05, 4),
                "match_label": "Possible match",
                "score_components": {"text_similarity": 0.7},
                "positive_reasons": ["Shared attributes"],
                "conflicting_info": [],
                "algorithm_version": "stage5-v1.0",
                "review_status": "pending",
                "created_at": shared_ts,
                "updated_at": shared_ts,
            }
        )
        seeded_ids.append(mid)

    collected: list[str] = []
    cursor = None
    for _ in range(4):
        url = "/api/v1/matches?limit=2" + (f"&cursor={cursor}" if cursor else "")
        res = client.get(url, headers={"Authorization": "Bearer student-token"})
        assert res.status_code == 200
        data = res.json()
        collected.extend(item["match_id"] for item in data["items"])
        cursor = data["next_cursor"]
        if not cursor:
            break

    assert len(collected) == 5
    assert set(collected) == set(seeded_ids)

    # Per-user rate limit cannot be bypassed by rotating X-Forwarded-For IP headers
    for i in range(10):
        r = client.post(
            "/api/v1/matches/refresh",
            headers={"Authorization": "Bearer student-token", "X-Forwarded-For": f"10.0.0.{i + 1}"},
            json={},
        )
        assert r.status_code == 200
    r_blocked = client.post(
        "/api/v1/matches/refresh",
        headers={"Authorization": "Bearer student-token", "X-Forwarded-For": "10.0.0.99"},
        json={},
    )
    assert r_blocked.status_code == 429

