"""[Playwright Browser Tests with Mocked Firebase Backend] End-to-end browser verification across all 11 pages & 3 viewports."""

from pathlib import Path
import socket
import threading
import time
from typing import Any

import pytest
import uvicorn

from backend.config import Settings
from backend.errors import AuthenticationError
from backend.main import create_app
from backend.security import rate_limiter
from backend.services.audit_service import audit_logger
from backend.services.auth_service import auth_service
from backend.services.fraud_service import fraud_service
from backend.services.report_service import report_service
from backend.services.security_workflow_service import workflow_service
from backend.services.storage_service import storage_service
from tests.test_security_stage3 import VALID_PNG, FakeFirebaseManager

sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _launch_browser(pw: Any):
    for channel in ("chrome", "msedge", None):
        try:
            kwargs: dict[str, Any] = {"headless": True}
            if channel:
                kwargs["channel"] = channel
            return pw.chromium.launch(**kwargs)
        except Exception:
            continue
    pytest.skip("No Playwright Chromium/Chrome/Edge browser executable available.")


@pytest.fixture()
def live_browser_server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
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

    async def fake_identity_toolkit(endpoint: str, payload: dict[str, Any], api_key: str) -> dict[str, Any]:
        if endpoint == "accounts:signInWithPassword":
            email = payload.get("email")
            if payload.get("password") != "ValidPass123!":
                raise AuthenticationError("Invalid login")
            token_map = {
                "student@example.edu": "student-token",
                "finder@example.edu": "finder-token",
                "admin@example.edu": "admin-token",
            }
            if email in token_map:
                tok = token_map[email]
                uid = fake_mgr.auth.tokens[tok]["uid"]
                fake_mgr.auth.revoked_uids.discard(uid)
                return {"idToken": tok, "expiresIn": "3600"}
        if endpoint == "accounts:sendOobCode":
            return {"email": payload.get("email", "")}
        raise AuthenticationError("Invalid login")

    monkeypatch.setattr(auth_service, "_post_identity_toolkit", fake_identity_toolkit)

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    settings = Settings(
        app_env="test",
        cors_origins=base_url,
        firebase_web_api_key="test-web-key",
        rate_limit_requests=500,
        auth_rate_limit_requests=50,
        max_upload_size_mb=5,
    )
    app = create_app(settings)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    for _ in range(40):
        if server.started:
            break
        time.sleep(0.1)
    assert server.started, "Test Uvicorn server failed to start"

    try:
        yield base_url, tmp_path
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_playwright_end_to_end_flows_and_responsive_viewports(live_browser_server) -> None:
    base_url, tmp_path = live_browser_server

    valid_png_file = tmp_path / "valid-item.png"
    valid_png_file.write_bytes(VALID_PNG)
    bad_png_file = tmp_path / "spoofed.png"
    bad_png_file.write_bytes(b"NOT_A_PNG_HEADER_PAYLOAD")

    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        page_errors: list[str] = []

        try:
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Landing page + health banner + responsive overflow check across 3 viewports
            page.goto(f"{base_url}/index.html", wait_until="networkidle")
            assert "FastAPI Online" in page.locator("#backend-status-text").inner_text()

            for width, height in ((1440, 900), (768, 1024), (390, 844)):
                page.set_viewport_size({"width": width, "height": height})
                overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                assert not overflow, f"Horizontal overflow detected on index.html at {width}x{height}"

            # Verify mobile menu button & popover at 390px
            page.set_viewport_size({"width": 390, "height": 844})
            menu_btn = page.locator(".menu-button")
            menu_btn.wait_for(state="visible", timeout=3000)
            menu_btn.click()
            assert page.locator("#site-menu").evaluate("el => el.matches(':popover-open')")
            page.keyboard.press("Escape")

            # Back to desktop viewport for functional end-to-end checks
            page.set_viewport_size({"width": 1440, "height": 900})

            # 2. Registration validation & creation
            page.goto(f"{base_url}/register.html", wait_until="networkidle")
            page.fill("#register-name", "Maya Patel")
            page.fill("#register-email", "maya.browser@example.edu")
            page.select_option("#register-role", "finder")
            page.fill("#register-password", "ValidPass123!")
            page.fill("#register-confirm-password", "ValidPass123!")
            # Unchecked terms triggers visible validation banner
            page.click('#register-form button[type="submit"]')
            assert not page.locator("#register-error-banner").is_hidden()

            page.check("#accept-terms")
            page.click('#register-form button[type="submit"]')
            page.locator("#register-success-banner").wait_for(state="visible", timeout=5000)

            # 3. Login validation, Forgot Password modal, and Finder sign-in
            page.goto(f"{base_url}/login.html", wait_until="networkidle")
            page.click("#forgot-open-btn")
            assert page.locator("#forgot-dialog").evaluate("el => el.open")
            page.click("#forgot-cancel-btn")
            assert not page.locator("#forgot-dialog").evaluate("el => el.open")

            page.fill("#login-email", "finder@example.edu")
            page.fill("#login-password", "WrongPass123!")
            page.click('#login-form button[type="submit"]')
            page.locator("#login-error-banner").wait_for(state="visible", timeout=5000)

            page.fill("#login-password", "ValidPass123!")
            page.click('#login-form button[type="submit"]')
            page.wait_for_url("**/dashboard.html", timeout=8000)

            # Session restoration after browser reload
            page.reload(wait_until="networkidle")
            assert "Finder One" in page.locator("#dashboard-welcome").inner_text()

            # 4. Report Found item with invalid upload rejection + valid PNG preview & submission
            page.goto(f"{base_url}/report-found.html", wait_until="networkidle")
            page.set_input_files("#found-image", str(bad_png_file))
            page.wait_for_timeout(300)
            assert "failed binary header validation" in page.locator("#found-upload-error").inner_text()

            page.set_input_files("#found-image", str(valid_png_file))
            page.locator('[data-image-uploader][data-preview-ready="true"]').wait_for(timeout=5000)
            page.fill("#found-title", "Playwright Blue Jacket")
            page.select_option("#found-category", "clothing")
            page.fill("#found-description", "Warm fleece jacket found on library bench near staircase.")
            page.fill("#found-datetime", "2026-12-09T11:30")
            page.fill("#found-location", "Central Library — Floor 2")
            page.select_option("#found-visibility", "public_summary")
            page.fill("#found-private", "Small star pin inside pocket")
            page.click('#report-found-form button[type="submit"]')
            page.locator("#report-submit-status").wait_for(state="visible", timeout=8000)
            assert "FOUND-" in page.locator("#report-submit-text").inner_text()

            # 5. Unauthorized access to admin.html as non-admin Finder -> 403 error banner & hidden content
            page.goto(f"{base_url}/admin.html", wait_until="networkidle")
            page.locator("#admin-error-banner").wait_for(state="visible", timeout=5000)
            assert page.locator("#admin-protected-content").is_hidden()

            # Sign out via header profile popover
            page.click('button[popovertarget="header-profile-popover"]')
            page.click("#header-signout-btn")
            page.wait_for_url("**/login.html", timeout=8000)

            # 6. Student logs in -> Dashboard CRUD + Search + Item Detail + Claim & Verification
            page.fill("#login-email", "student@example.edu")
            page.fill("#login-password", "ValidPass123!")
            page.click('#login-form button[type="submit"]')
            page.wait_for_url("**/dashboard.html", timeout=8000)

            page.goto(f"{base_url}/report-lost.html", wait_until="networkidle")
            page.fill("#lost-title", "Playwright Lost Bottle")
            page.select_option("#lost-category", "other")
            page.fill("#lost-description", "Silver insulated bottle lost after afternoon workshop.")
            page.fill("#lost-datetime", "2026-12-09T10:15")
            page.fill("#lost-location", "Innovation Hub")
            page.fill("#lost-traits", "Dented bottom edge")
            page.click('#report-lost-form button[type="submit"]')
            page.locator("#report-submit-status").wait_for(state="visible", timeout=8000)

            # Dashboard edit dialog, status transition, and HTTP 204 deletion
            page.goto(f"{base_url}/dashboard.html", wait_until="networkidle")
            page.locator("#dashboard-activity-list article").first.wait_for(state="visible", timeout=5000)
            assert page.locator("#stat-lost-count").inner_text() == "1"

            page.click("#dashboard-activity-list article button:has-text('Edit')")
            assert page.locator("#edit-report-dialog").evaluate("el => el.open")
            page.fill("#edit-location", "Updated Hub Hall")
            page.click('#edit-report-form button[type="submit"]')
            page.wait_for_timeout(500)
            assert "Updated Hub Hall" in page.locator("#dashboard-activity-list").inner_text()

            page.click("#dashboard-activity-list article button:has-text('Mark Recovered')")
            page.wait_for_timeout(500)
            assert "recovered" in page.locator("#dashboard-activity-list").inner_text().lower()

            page.click("#dashboard-activity-list article button:has-text('Delete')")
            assert page.locator("#delete-confirm-dialog").evaluate("el => el.open")
            page.click('#delete-confirm-form button[type="submit"]')
            page.locator("#dashboard-empty-state").wait_for(state="visible", timeout=5000)

            # Student reports a matching item -> Stage 7 AI Assist & Approximate Map Picker + Stage 5 Matches
            page.goto(f"{base_url}/report-lost.html", wait_until="networkidle")
            page.fill("#lost-title", "Navy Fleece Jacket")
            page.select_option("#lost-category", "clothing")
            page.fill("#lost-description", "Warm blue fleece jacket misplaced on library bench near stairs.")
            page.click("#lost-ai-assist-btn")
            page.locator("#lost-ai-assist-panel").wait_for(state="visible", timeout=5000)
            assert "Local Fallback" in page.locator("#lost-ai-provider-badge").inner_text()
            page.click("#lost-ai-apply-btn")
            page.fill("#lost-datetime", "2026-12-09T11:00")
            page.fill("#lost-location", "Central Library")
            page.click("#lost-map-canvas button:has-text('Central Library')")
            assert page.locator("#lost-map-consent").is_checked()
            page.fill("#lost-traits", "Yellow stitch on sleeve cuff")
            page.click('#report-lost-form button[type="submit"]')
            page.locator("#report-submit-status").wait_for(state="visible", timeout=8000)

            # Public search + Stage 5 AI Smart Matches + Item Detail + Submit Claim + Verification attempt
            page.goto(f"{base_url}/matches.html", wait_until="networkidle")
            page.locator("#ai-matches-provider-status").wait_for(state="visible", timeout=5000)
            assert "stage5-v1.0" in page.locator("#ai-matches-provider-status").inner_text()
            page.locator("#ai-matches-grid article").first.wait_for(state="visible", timeout=5000)
            ai_text = page.locator("#ai-matches-grid").inner_text()
            assert "Strong potential match" in ai_text or "Possible match" in ai_text
            assert "Small star pin" not in ai_text
            page.click("#ai-matches-refresh-btn")
            page.wait_for_timeout(400)
            page.click("#ai-matches-grid article button:has-text('Not Relevant')")
            page.wait_for_timeout(400)
            assert "dismissed" in page.locator("#ai-matches-grid").inner_text()
            page.select_option("#ai-matches-status-filter", "pending")
            page.locator("#ai-matches-empty").wait_for(state="visible", timeout=5000)

            page.fill("#match-search", "jacket")
            page.locator("#matches-grid article").first.wait_for(state="visible", timeout=5000)
            assert "Small star pin" not in page.locator("#matches-grid").inner_text()

            page.click("#matches-grid article a:has-text('View Details')")
            page.wait_for_url("**/item-detail.html?*", timeout=8000)
            page.locator("#detail-content article").first.wait_for(state="visible", timeout=5000)
            assert "Playwright Blue Jacket" in page.locator("#detail-title").inner_text()
            page.locator("#detail-location-section").wait_for(state="visible", timeout=5000)

            page.click("#detail-content a:has-text('Submit Ownership Claim')")
            page.wait_for_url("**/verification.html?found_id=*", timeout=8000)
            page.fill("#claim-statement", "My blue fleece jacket has a small star pin inside the pocket.")
            page.fill("#claim-distinctive", "Yellow stitch near cuff")
            page.click('#claim-submit-form button[type="submit"]')
            page.locator("#claim-success-banner").wait_for(state="visible", timeout=5000)
            page.locator("#my-claims-list article").first.wait_for(state="visible", timeout=5000)

            # Open claim detail modal + add evidence + submit verification answer -> status under_review
            page.click("#my-claims-list article button:has-text('View Details')")
            assert page.locator("#claim-detail-dialog").evaluate("el => el.open")
            assert "Yellow stitch near cuff" in page.locator("#claim-detail-body").inner_text()
            page.click("#claim-detail-close-btn")

            page.fill("#my-claims-list article input[placeholder*='Add additional']", "Has spare button sewn inside")
            page.click("#my-claims-list article button:has-text('Add Evidence')")
            page.wait_for_timeout(400)
            assert "under_review" in page.locator("#my-claims-list").inner_text()

            # Sign out student -> Finder requests more info, then checks notifications & approves claim
            page.click('button[popovertarget="header-profile-popover"]')
            page.click("#header-signout-btn")
            page.wait_for_url("**/login.html", timeout=8000)

            page.fill("#login-email", "finder@example.edu")
            page.fill("#login-password", "ValidPass123!")
            page.click('#login-form button[type="submit"]')
            page.wait_for_url("**/dashboard.html", timeout=8000)

            page.goto(f"{base_url}/verification.html", wait_until="networkidle")
            page.locator("#my-claims-list article").first.wait_for(state="visible", timeout=5000)
            page.click("#my-claims-list article button:has-text('Approve Claim')")
            page.wait_for_timeout(400)
            assert "approved" in page.locator("#my-claims-list").inner_text()
            page.click("#my-claims-list article button:has-text('Confirm Handoff Desk')")
            page.wait_for_timeout(400)
            assert "Campus Security Desk" in page.locator("#my-claims-list").inner_text()
            page.locator("#recovery-list article").first.wait_for(state="visible", timeout=5000)
            page.click("#recovery-list article button:has-text('Confirm Recovered')")
            page.wait_for_timeout(400)
            assert "handoff_in_progress" in page.locator("#recovery-list").inner_text()

            page.goto(f"{base_url}/notifications.html", wait_until="networkidle")
            page.locator("#notifications-list article").first.wait_for(state="visible", timeout=5000)
            page.click("#notifications-mark-all-btn")
            page.wait_for_timeout(500)
            assert "0 Unread" in page.locator("#notif-unread-summary").inner_text()

            # Sign out Finder -> Admin checks admin.html reports, claims, and alerts
            page.click('button[popovertarget="header-profile-popover"]')
            page.click("#header-signout-btn")
            page.wait_for_url("**/login.html", timeout=8000)

            page.fill("#login-email", "admin@example.edu")
            page.fill("#login-password", "ValidPass123!")
            page.click('#login-form button[type="submit"]')
            page.wait_for_url("**/dashboard.html", timeout=8000)

            page.goto(f"{base_url}/admin.html", wait_until="networkidle")
            page.locator("#admin-protected-content").wait_for(state="visible", timeout=5000)
            page.locator("#admin-reports-tbody tr").first.wait_for(state="visible", timeout=5000)
            page.click("#admin-reports-tbody tr button:has-text('Flag')")
            page.locator("#admin-alerts-tbody tr").first.wait_for(state="visible", timeout=5000)
            assert "suspicious_report_flagged" in page.locator("#admin-alerts-tbody").inner_text()

            # Tablet & mobile layout check across key pages without horizontal overflow
            for url in (
                f"{base_url}/dashboard.html",
                f"{base_url}/matches.html",
                f"{base_url}/verification.html",
                f"{base_url}/notifications.html",
                f"{base_url}/admin.html",
            ):
                page.goto(url, wait_until="networkidle")
                for width, height in ((768, 1024), (390, 844)):
                    page.set_viewport_size({"width": width, "height": height})
                    overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                    assert not overflow, f"Horizontal overflow on {url} at {width}x{height}"

            assert not page_errors, f"Uncaught JS page errors observed: {page_errors}"
        finally:
            browser.close()
