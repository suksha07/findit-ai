"""Modular Stage 5 AI Smart Matching Engine components for FindIt.AI."""

from backend.ai_agents.date_matcher import DateMatchResult, evaluate_date_match
from backend.ai_agents.image_matcher import ImageMatchResult, evaluate_image_match
from backend.ai_agents.location_matcher import LocationMatchResult, evaluate_location_match
from backend.ai_agents.matching_engine import (
    MatchingEngine,
    MatchingWeights,
    MatchEvaluation,
    classify_match_label,
)
from backend.ai_agents.text_matcher import TextMatchResult, evaluate_text_match

__all__ = [
    "DateMatchResult",
    "ImageMatchResult",
    "LocationMatchResult",
    "MatchEvaluation",
    "MatchingEngine",
    "MatchingWeights",
    "TextMatchResult",
    "classify_match_label",
    "evaluate_date_match",
    "evaluate_image_match",
    "evaluate_location_match",
    "evaluate_text_match",
]
