"""Stage 7 Google Maps configuration and approximate public location suggestion service."""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from backend.config import Settings, get_settings
from backend.security import sanitize_text_input

logger = logging.getLogger("findit.maps")

# Fallback public campus/civic landmark suggestions used strictly when Google Maps API key is absent.
DEFAULT_CAMPUS_ZONES: tuple[dict[str, Any], ...] = (
    {"label": "Central Library (Approximate Zone)", "area": "Central Library", "lat": 12.9721, "lng": 77.5948},
    {"label": "Student Union & Food Court (Approximate Zone)", "area": "Student Union", "lat": 12.9710, "lng": 77.5960},
    {"label": "Engineering Block Plaza (Approximate Zone)", "area": "Engineering Block", "lat": 12.9732, "lng": 77.5935},
    {"label": "Main Bus & Metro Gate (Approximate Zone)", "area": "Main Gate Transit", "lat": 12.9698, "lng": 77.5924},
    {"label": "Sports Complex Pavilion (Approximate Zone)", "area": "Sports Complex", "lat": 12.9740, "lng": 77.5972},
    {"label": "Science Auditorium Courtyard (Approximate Zone)", "area": "Science Auditorium", "lat": 12.9715, "lng": 77.5918},
)

_SENSITIVE_UNIT_RE = re.compile(
    r"\b(?:room|rm|desk|apt|apartment|flat|suite|door|house|locker|cabin)\s*#?\s*[a-z0-9\-]+\b",
    re.IGNORECASE,
)


def scrub_precise_address_details(raw_label: str) -> str:
    """Keep suggested place descriptions approximate by removing room/desk/apartment identifiers."""
    cleaned = _SENSITIVE_UNIT_RE.sub("", raw_label or "")
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip(" ,-")
    return sanitize_text_input(cleaned or "Campus / Public Area", field_name="location")


class MapsService:
    """Privacy-preserving Google Maps integration with safe unconfigured fallback."""

    PLACES_AUTOCOMPLETE_URL = "https://maps.googleapis.com/maps/api/place/autocomplete/json"

    def get_client_config(self, settings: Settings | None = None) -> dict[str, Any]:
        """
        Return safe frontend map setup WITHOUT exposing secret server `google_maps_api_key`.
        Only an explicitly configured HTTP-referrer-restricted `google_maps_browser_key` is returned.
        """
        cfg = settings or get_settings()
        browser_key = cfg.google_maps_browser_key.strip()
        server_key_present = bool(cfg.google_maps_api_key.strip())
        return {
            "maps_configured": bool(browser_key),
            "server_suggestions_configured": server_key_present,
            "browser_api_key": browser_key or None,
            "provider": "google_maps_js" if browser_key else "offline_approximate_picker",
            "default_center": {"lat": cfg.maps_default_lat, "lng": cfg.maps_default_lng},
            "approximate_precision_decimals": cfg.maps_approximate_precision_decimals,
            "privacy_notice": (
                "Coordinates are only saved with explicit user consent and are rounded to an approximate zone "
                "for authorized viewers."
            ),
            "preset_zones": list(DEFAULT_CAMPUS_ZONES),
        }

    async def suggest_locations(
        self,
        *,
        query: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Suggest approximate public locations via Google Places API when configured, or local fallback."""
        cfg = settings or get_settings()
        cleaned_query = sanitize_text_input(query, field_name="query", allow_newlines=False).strip()
        if len(cleaned_query) < 2:
            return {
                "google_places_available": bool(cfg.google_maps_api_key.strip()),
                "provider_status": "query_too_short",
                "suggestions": [],
            }

        api_key = cfg.google_maps_api_key.strip()
        if not api_key:
            q_lower = cleaned_query.lower()
            matches = [
                {
                    "label": z["label"],
                    "approximate_area": z["area"],
                    "latitude": round(float(z["lat"]), cfg.maps_approximate_precision_decimals),
                    "longitude": round(float(z["lng"]), cfg.maps_approximate_precision_decimals),
                    "source": "offline_preset",
                }
                for z in DEFAULT_CAMPUS_ZONES
                if q_lower in z["label"].lower() or q_lower in z["area"].lower()
            ]
            return {
                "google_places_available": False,
                "provider_status": "unavailable_fallback",
                "suggestions": matches[:5],
            }

        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                response = await client.get(
                    self.PLACES_AUTOCOMPLETE_URL,
                    params={
                        "input": cleaned_query,
                        "key": api_key,
                    },
                )
            if response.status_code != 200:
                logger.warning("Google Places suggestion returned HTTP %s", response.status_code)
                return {
                    "google_places_available": False,
                    "provider_status": "google_maps_error_fallback",
                    "suggestions": [],
                }
            payload = response.json()
            predictions = payload.get("predictions") or []
            suggestions = []
            for pred in predictions[:5]:
                desc = scrub_precise_address_details(str(pred.get("description") or ""))
                suggestions.append(
                    {
                        "label": desc,
                        "approximate_area": desc,
                        "place_id": str(pred.get("place_id") or "")[:80],
                        "source": "google_places",
                    }
                )
            return {
                "google_places_available": True,
                "provider_status": "configured_google_places",
                "suggestions": suggestions,
            }
        except Exception as exc:
            logger.warning("Google Places lookup failed safely: %s", type(exc).__name__)
            return {
                "google_places_available": False,
                "provider_status": "google_maps_error_fallback",
                "suggestions": [],
            }


maps_service = MapsService()
