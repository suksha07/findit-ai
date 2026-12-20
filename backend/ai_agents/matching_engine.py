"""Configurable weighted matching engine orchestrating text, category, location, date, and image matchers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from backend.ai_agents.date_matcher import evaluate_date_match
from backend.ai_agents.image_matcher import ImageComparator, evaluate_image_match
from backend.ai_agents.location_matcher import evaluate_location_match
from backend.ai_agents.text_matcher import evaluate_text_match
from backend.config import Settings
from backend.firebase import FirebaseManager, firebase_manager

SCORE_DISCLAIMER = (
    "Heuristic ranking score only — not a calibrated probability or automated ownership verification."
)


@dataclass(frozen=True)
class MatchingWeights:
    """Configurable baseline factor weights (normalized across available components)."""

    text: float = 0.40
    category: float = 0.20
    location: float = 0.15
    date: float = 0.10
    image: float = 0.15

    @classmethod
    def from_settings(cls, settings: Settings) -> "MatchingWeights":
        return cls(
            text=settings.matching_weight_text,
            category=settings.matching_weight_category,
            location=settings.matching_weight_location,
            date=settings.matching_weight_date,
            image=settings.matching_weight_image,
        )


def classify_match_label(overall_score: float) -> str:
    """Map normalized ranking score to non-probabilistic Stage 5 confidence tier."""
    if overall_score >= 0.70:
        return "Strong potential match"
    if overall_score >= 0.45:
        return "Possible match"
    return "Low similarity"


@dataclass(frozen=True)
class MatchEvaluation:
    """Complete explainable match evaluation result."""

    overall_score: float
    match_label: str
    score_components: dict[str, Any]
    positive_reasons: list[str]
    conflicting_info: list[str]
    algorithm_version: str
    gemini_used: bool
    image_matching_used: bool
    score_disclaimer: str = SCORE_DISCLAIMER


class MatchingEngine:
    """Combines domain matchers into an explainable, normalized ranking score."""

    def __init__(
        self,
        *,
        settings: Settings,
        firebase_mgr: FirebaseManager = firebase_manager,
        image_comparator: ImageComparator | None = None,
    ) -> None:
        self._settings = settings
        self._firebase_mgr = firebase_mgr
        self._weights = MatchingWeights.from_settings(settings)
        self._image_comparator = image_comparator

    async def evaluate_pair(
        self,
        lost_doc: dict[str, Any],
        found_doc: dict[str, Any],
        *,
        allow_gemini: bool = True,
    ) -> MatchEvaluation:
        """Evaluate a lost/found report pair with normalized weights and explainable reasons."""
        text_res = await evaluate_text_match(
            lost_doc,
            found_doc,
            settings=self._settings,
            allow_gemini=allow_gemini,
        )
        loc_res = evaluate_location_match(lost_doc, found_doc)
        date_res = evaluate_date_match(lost_doc, found_doc)
        img_res = await evaluate_image_match(
            lost_doc,
            found_doc,
            firebase_mgr=self._firebase_mgr,
            settings=self._settings,
            custom_comparator=self._image_comparator,
        )

        raw_weights: dict[str, float] = {
            "text": max(0.0, self._weights.text),
            "category": max(0.0, self._weights.category),
            "location": max(0.0, self._weights.location),
            "date": max(0.0, self._weights.date),
        }
        raw_scores: dict[str, float] = {
            "text": text_res.text_similarity,
            "category": text_res.category_similarity,
            "location": loc_res.score,
            "date": date_res.score,
        }

        if img_res.available and img_res.score is not None:
            raw_weights["image"] = max(0.0, self._weights.image)
            raw_scores["image"] = img_res.score

        weight_sum = sum(raw_weights.values()) or 1.0
        active_weights = {k: round(v / weight_sum, 4) for k, v in raw_weights.items()}

        overall = sum(raw_scores[k] * (raw_weights[k] / weight_sum) for k in raw_weights)
        overall_rounded = round(max(0.0, min(1.0, overall)), 4)

        positive_reasons = list(text_res.positive_reasons)
        if loc_res.reason:
            positive_reasons.append(loc_res.reason)
        if date_res.reason:
            positive_reasons.append(date_res.reason)
        if img_res.available and img_res.reason:
            positive_reasons.append(img_res.reason)

        conflicting_info = list(text_res.conflicting_info)
        if loc_res.conflict:
            conflicting_info.append(loc_res.conflict)
        if date_res.conflict:
            conflicting_info.append(date_res.conflict)
        if img_res.conflict:
            conflicting_info.append(img_res.conflict)

        score_components = {
            "text_similarity": text_res.text_similarity,
            "category_similarity": text_res.category_similarity,
            "location_similarity": loc_res.score,
            "date_similarity": date_res.score,
            "image_similarity": img_res.score,
            "image_status": img_res.status,
            "text_mode": text_res.mode,
            "location_mode": loc_res.mode,
            "hours_difference": date_res.hours_difference,
            "active_weights": active_weights,
        }

        return MatchEvaluation(
            overall_score=overall_rounded,
            match_label=classify_match_label(overall_rounded),
            score_components=score_components,
            positive_reasons=positive_reasons,
            conflicting_info=conflicting_info,
            algorithm_version=self._settings.matching_algorithm_version,
            gemini_used=text_res.gemini_used or (img_res.status == "gemini_vision"),
            image_matching_used=img_res.available,
        )
