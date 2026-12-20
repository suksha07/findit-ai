"""Approximate public location matcher with optional Haversine distance when coordinates exist."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
import math
import re
from typing import Any

from backend.services.report_service import _mask_public_location

LOC_TOKEN_PATTERN = re.compile(r"[a-z0-9]{2,}")
IGNORED_AREA_WORDS = {"approximate", "area", "protected", "near", "the", "block", "building"}

LOC_SYNONYMS: dict[str, str] = {
    "lib": "library",
    "cafeteria": "cafe",
    "canteen": "cafe",
    "metro": "transit",
    "station": "transit",
    "subway": "transit",
    "auditorium": "hall",
    "complex": "center",
    "centre": "center",
}


@dataclass(frozen=True)
class LocationMatchResult:
    """Privacy-safe spatial similarity evaluation between two reports."""

    score: float
    mode: str
    public_lost_location: str
    public_found_location: str
    reason: str | None = None
    conflict: str | None = None


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius_km = 6371.0
    p1 = math.radians(lat1)
    p2 = math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * radius_km * math.asin(min(1.0, math.sqrt(a)))


def _extract_valid_coords(doc: dict[str, Any]) -> tuple[float, float] | None:
    lat = doc.get("latitude")
    lon = doc.get("longitude")
    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
        if -90.0 <= float(lat) <= 90.0 and -180.0 <= float(lon) <= 180.0:
            return float(lat), float(lon)
    return None


def _normalize_area_tokens(public_loc: str) -> set[str]:
    tokens: set[str] = set()
    for raw in LOC_TOKEN_PATTERN.findall(public_loc.lower()):
        if raw in IGNORED_AREA_WORDS:
            continue
        tokens.add(LOC_SYNONYMS.get(raw, raw))
    return tokens


def evaluate_location_match(lost_doc: dict[str, Any], found_doc: dict[str, Any]) -> LocationMatchResult:
    """
    Compare approximate public locations without exposing room/desk/street numbers
    and without inventing geographic coordinates.
    """
    pub_lost = str(lost_doc.get("public_location") or _mask_public_location(str(lost_doc.get("location", ""))))
    pub_found = str(found_doc.get("public_location") or _mask_public_location(str(found_doc.get("location", ""))))

    coords_l = _extract_valid_coords(lost_doc)
    coords_f = _extract_valid_coords(found_doc)

    if coords_l and coords_f:
        dist_km = _haversine_km(coords_l[0], coords_l[1], coords_f[0], coords_f[1])
        if dist_km <= 0.3:
            score = 1.0
        elif dist_km <= 1.0:
            score = 0.85
        elif dist_km <= 3.0:
            score = 0.65
        elif dist_km <= 10.0:
            score = 0.35
        else:
            score = 0.10

        return LocationMatchResult(
            score=score,
            mode="coordinates_haversine",
            public_lost_location=pub_lost,
            public_found_location=pub_found,
            reason=f"Approximate coordinates within {dist_km:.1f} km ({pub_found})" if score >= 0.65 else None,
            conflict=f"Reported areas are {dist_km:.1f} km apart" if score < 0.4 else None,
        )

    toks_l = _normalize_area_tokens(pub_lost)
    toks_f = _normalize_area_tokens(pub_found)

    clean_l = pub_lost.replace("(approximate area)", "").strip().lower()
    clean_f = pub_found.replace("(approximate area)", "").strip().lower()

    if clean_l and clean_l == clean_f:
        return LocationMatchResult(
            score=1.0,
            mode="text_approximate",
            public_lost_location=pub_lost,
            public_found_location=pub_found,
            reason=f"Same approximate location area ({pub_found})",
        )

    overlap = toks_l & toks_f
    union = toks_l | toks_f
    jaccard = (len(overlap) / len(union)) if union else 0.0
    seq = SequenceMatcher(None, clean_l, clean_f).ratio() if (clean_l and clean_f) else 0.0
    score = round(max(0.0, min(1.0, (0.65 * jaccard) + (0.35 * seq))), 4)

    reason = (
        f"Nearby/overlapping area keywords ({', '.join(sorted(overlap)[:3])})"
        if overlap
        else (f"Similar area phrasing ({pub_found})" if score >= 0.6 else None)
    )
    conflict = (
        f"Approximate locations differ ({pub_lost} vs {pub_found})"
        if score < 0.25
        else None
    )

    return LocationMatchResult(
        score=score,
        mode="text_approximate",
        public_lost_location=pub_lost,
        public_found_location=pub_found,
        reason=reason,
        conflict=conflict,
    )
