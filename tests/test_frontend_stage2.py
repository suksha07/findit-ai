"""Automated structural, navigation, form, privacy, and responsive checks across Stage 4C pages."""

from html.parser import HTMLParser
from pathlib import Path

from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

NAV_PAGES = [
    "index.html",
    "login.html",
    "register.html",
    "dashboard.html",
    "report-lost.html",
    "report-found.html",
    "matches.html",
    "verification.html",
    "notifications.html",
    "admin.html",
]

ALL_PAGES = [*NAV_PAGES, "item-detail.html"]


class PageInspector(HTMLParser):
    """Collects landmarks, links, labels, IDs, images, and form controls from an HTML file."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.ids: list[str] = []
        self.id_set: set[str] = set()
        self.inline_handlers: list[tuple[str, str]] = []
        self.label_fors: list[str] = []
        self.nav_links: list[tuple[str, str | None]] = []
        self.all_hrefs: list[str] = []
        self.img_srcs: list[str] = []
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []
        self.has_viewport = False
        self.body_data_page: str | None = None
        self._in_site_menu = False
        self._ul_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self.tags.append(tag)

        if "id" in attr_map and attr_map["id"]:
            self.ids.append(attr_map["id"])
            self.id_set.add(attr_map["id"])

        for attr_name, _ in attrs:
            if attr_name.startswith("on"):
                self.inline_handlers.append((tag, attr_name))

        if tag == "meta" and attr_map.get("name") == "viewport":
            content = attr_map.get("content") or ""
            if "width=device-width" in content:
                self.has_viewport = True

        if tag == "body":
            self.body_data_page = attr_map.get("data-page")

        if tag == "ul" and attr_map.get("id") == "site-menu":
            self._in_site_menu = True
            self._ul_depth = 1
        elif tag == "ul" and self._in_site_menu:
            self._ul_depth += 1

        if tag == "a":
            href = attr_map.get("href")
            if href:
                self.all_hrefs.append(href)
                if self._in_site_menu:
                    self.nav_links.append((href, attr_map.get("aria-current")))

        if tag == "label" and attr_map.get("for"):
            self.label_fors.append(attr_map["for"])  # type: ignore[arg-type]

        if tag == "img" and attr_map.get("src"):
            self.img_srcs.append(attr_map["src"])  # type: ignore[arg-type]

        if tag == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])  # type: ignore[arg-type]

        if tag == "link" and attr_map.get("rel") == "stylesheet" and attr_map.get("href"):
            self.stylesheets.append(attr_map["href"])  # type: ignore[arg-type]

    def handle_endtag(self, tag: str) -> None:
        if tag == "ul" and self._in_site_menu:
            self._ul_depth -= 1
            if self._ul_depth <= 0:
                self._in_site_menu = False


def _parse_page(filename: str) -> PageInspector:
    html = (FRONTEND_DIR / filename).read_text(encoding="utf-8")
    parser = PageInspector()
    parser.feed(html)
    return parser


def test_all_pages_semantics_navigation_and_assets() -> None:
    for page in ALL_PAGES:
        p = _parse_page(page)
        assert p.has_viewport, f"{page} missing responsive viewport meta tag"
        assert p.body_data_page, f"{page} missing body[data-page]"
        assert p.tags.count("h1") >= 1, f"{page} missing <h1>"
        assert len(p.ids) == len(p.id_set), f"{page} contains duplicate IDs"
        assert not p.inline_handlers, f"{page} contains inline JS handlers: {p.inline_handlers}"
        for landmark in ("header", "nav", "main", "footer"):
            assert landmark in p.tags, f"{page} missing semantic <{landmark}>"

        nav_hrefs = [href for href, _ in p.nav_links]
        assert len(nav_hrefs) == 10, f"{page} should link all 10 primary pages in #site-menu"
        for href, current in p.nav_links:
            assert (FRONTEND_DIR / href).is_file(), f"{page} broken nav link: {href}"
            if href == page:
                assert current == "page", f"{page} nav link missing aria-current='page'"

        for href in p.all_hrefs:
            if href.startswith("#") or href.startswith("http"):
                continue
            target = href.split("?", 1)[0].split("#", 1)[0]
            if target:
                assert (FRONTEND_DIR / target).is_file(), f"{page} broken href: {href}"

        for asset in [*p.img_srcs, *p.scripts, *p.stylesheets]:
            assert (FRONTEND_DIR / asset).is_file(), f"{page} missing asset: {asset}"

        for for_id in p.label_fors:
            assert for_id in p.id_set, f"{page} label for='{for_id}' has no matching id"


def test_stage4c_required_controls_present_per_page() -> None:
    required_ids = {
        "index.html": {"landing-search-form", "landing-search-input", "backend-status-banner"},
        "login.html": {"login-form", "login-email", "login-password", "remember-me", "google-signin-btn", "forgot-dialog"},
        "register.html": {"register-form", "register-name", "register-email", "register-role", "register-password", "register-confirm-password", "accept-terms"},
        "dashboard.html": {"dashboard-welcome", "stat-lost-count", "stat-found-count", "stat-active-count", "stat-recovered-count", "dashboard-activity-list", "edit-report-dialog", "delete-confirm-dialog"},
        "report-lost.html": {"report-lost-form", "lost-title", "lost-category", "lost-image", "lost-description", "lost-datetime", "lost-timezone", "lost-location", "lost-visibility", "lost-traits"},
        "report-found.html": {"report-found-form", "found-title", "found-category", "found-image", "found-description", "found-datetime", "found-timezone", "found-location", "found-visibility", "found-private"},
        "matches.html": {"ai-matches-section", "ai-matches-grid", "ai-matches-refresh-btn", "search-report-type", "match-search", "match-category", "search-status", "search-location", "search-date-from", "search-date-to", "search-sort-order", "matches-grid"},
        "item-detail.html": {"detail-title", "detail-content", "detail-error-banner"},
        "verification.html": {"claim-submit-form", "claim-found-id", "claim-statement", "claim-distinctive", "claim-evidence-image", "my-claims-list", "my-claims-empty", "claim-detail-dialog"},
        "notifications.html": {"notifications-list", "notifications-refresh-btn"},
        "admin.html": {"admin-protected-content", "admin-stat-users", "admin-stat-reports", "admin-reports-tbody", "admin-claims-tbody", "admin-claims-status-filter", "admin-alerts-tbody", "health-json-output"},
    }
    for page, ids in required_ids.items():
        parsed = _parse_page(page)
        missing = ids - parsed.id_set
        assert not missing, f"{page} missing required IDs: {missing}"


def test_demo_removed_and_5mb_upload_security_enforced() -> None:
    assert not (FRONTEND_DIR / "js" / "store.js").exists()

    ui_js = (FRONTEND_DIR / "js" / "ui.js").read_text(encoding="utf-8")
    pages_js = (FRONTEND_DIR / "js" / "pages.js").read_text(encoding="utf-8")
    css = (FRONTEND_DIR / "css" / "styles.css").read_text(encoding="utf-8")
    nav_js = (FRONTEND_DIR / "js" / "nav.js").read_text(encoding="utf-8")

    assert "5 * 1024 * 1024" in ui_js
    assert "detectImageFormatByBytes" in ui_js
    assert "localStorage" not in pages_js
    assert "localStorage" not in ui_js
    assert "Sample Demo Data" not in pages_js
    assert "@media (max-width: 900px)" in css
    assert "ResizeObserver" in nav_js

    for page in ALL_PAGES:
        text = (FRONTEND_DIR / page).read_text(encoding="utf-8")
        assert "Sample Demo Data" not in text, f"{page} still contains demo data label"
        assert "Demo Preview" not in text, f"{page} still contains demo preview text"


def test_all_stage4c_pages_served_with_tagline_and_assets() -> None:
    app = create_app(Settings(app_env="test"))
    with TestClient(app) as client:
        res = client.get("/")
        assert res.status_code == 200
        assert "Lost something?" in res.text
        assert "Let AI find it." in res.text
        for page in ALL_PAGES:
            page_res = client.get(f"/{page}")
            assert page_res.status_code == 200
