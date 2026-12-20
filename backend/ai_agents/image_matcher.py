"""Authorized private-storage visual image similarity matcher with honest unconfigured fallback."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import logging
from typing import Any, Awaitable, Callable

from backend.config import Settings
from backend.firebase import FirebaseManager
from backend.models.reports import ReportStatus, ReportVisibility
from backend.security import CANONICAL_IMAGE_FORMATS, detect_image_magic_bytes

logger = logging.getLogger("findit.matching.image")


@dataclass(frozen=True)
class ImageMatchResult:
    """Visual comparison result (never leaks private storage paths or image IDs)."""

    available: bool
    score: float | None
    status: str
    reason: str | None = None
    conflict: str | None = None


def _is_eligible_public_image_report(report_data: dict[str, Any]) -> bool:
    return (
        str(report_data.get("visibility", "")) == ReportVisibility.PUBLIC_SUMMARY.value
        and str(report_data.get("status", "")) == ReportStatus.ACTIVE.value
        and bool(report_data.get("image_id"))
    )


def _read_validated_private_image_bytes(
    *,
    image_id: str,
    firebase_mgr: FirebaseManager,
    settings: Settings,
) -> tuple[bytes, str] | None:
    """Read raw image bytes from private Firebase Storage after validating format and size."""
    db = firebase_mgr.get_firestore()
    img_doc = db.collection("private_images").document(str(image_id)).get()
    if not img_doc.exists:
        return None
    img_data = img_doc.to_dict() or {}
    storage_path = img_data.get("storage_path")
    if not storage_path:
        return None

    bucket = firebase_mgr.get_storage_bucket()
    blob = bucket.blob(str(storage_path))
    raw_bytes: bytes | None = None
    if hasattr(blob, "download_as_bytes"):
        raw_bytes = blob.download_as_bytes()
    elif hasattr(bucket, "blobs") and str(storage_path) in getattr(bucket, "blobs", {}):
        # Support FakeBucket test fixture structure
        raw_bytes = bucket.blobs[str(storage_path)][0]

    if not raw_bytes or len(raw_bytes) > settings.max_upload_size_bytes:
        return None

    detected = detect_image_magic_bytes(raw_bytes)
    if detected is None or detected not in CANONICAL_IMAGE_FORMATS:
        return None
    _, mime_type = CANONICAL_IMAGE_FORMATS[detected]
    return raw_bytes, mime_type


async def _gemini_visual_compare(
    img_a: tuple[bytes, str],
    img_b: tuple[bytes, str],
    settings: Settings,
) -> dict[str, Any] | None:
    api_key = settings.gemini_api_key.strip()
    if not api_key:
        return None

    def _call_sync() -> dict[str, Any] | None:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        try:
            prompt = (
                "Compare these two lost-and-found item photographs for visual similarity "
                "(object type, color, shape, visible wear). Do not identify people. "
                "Return strict JSON: {similarity: float 0..1, reason: string <=100 chars, conflict: string <=100 chars}."
            )
            contents = [
                prompt,
                types.Part.from_bytes(data=img_a[0], mime_type=img_a[1]),
                types.Part.from_bytes(data=img_b[0], mime_type=img_b[1]),
            ]
            res = client.models.generate_content(
                model=settings.gemini_model,
                contents=contents,
                config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.1),
            )
            txt = (getattr(res, "text", None) or "").strip()
            return json.loads(txt) if txt else None
        finally:
            client.close()

    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_call_sync),
            timeout=settings.matching_gemini_timeout_seconds,
        )
    except Exception as exc:
        logger.warning("Gemini visual comparison failed safely: %s", type(exc).__name__)
        return None


async def _vision_label_compare(
    img_a: tuple[bytes, str],
    img_b: tuple[bytes, str],
    settings: Settings,
) -> dict[str, Any] | None:
    if not settings.google_application_credentials.strip():
        return None

    def _call_sync() -> dict[str, Any] | None:
        from google.cloud import vision

        client = vision.ImageAnnotatorClient()
        res_a = client.label_detection(image=vision.Image(content=img_a[0]))
        res_b = client.label_detection(image=vision.Image(content=img_b[0]))
        labels_a = {lbl.description.lower() for lbl in getattr(res_a, "label_annotations", []) if lbl.score >= 0.6}
        labels_b = {lbl.description.lower() for lbl in getattr(res_b, "label_annotations", []) if lbl.score >= 0.6}
        if not labels_a or not labels_b:
            return None
        shared = labels_a & labels_b
        union = labels_a | labels_b
        score = len(shared) / len(union) if union else 0.0
        return {
            "similarity": round(score, 4),
            "reason": f"Shared visual labels: {', '.join(sorted(shared)[:4])}" if shared else "",
            "conflict": "" if shared else "No shared Cloud Vision object labels detected",
        }

    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_call_sync),
            timeout=settings.matching_gemini_timeout_seconds,
        )
    except Exception as exc:
        logger.warning("Cloud Vision comparison failed safely: %s", type(exc).__name__)
        return None


ImageComparator = Callable[[tuple[bytes, str], tuple[bytes, str]], Awaitable[dict[str, Any] | None]]


async def evaluate_image_match(
    lost_doc: dict[str, Any],
    found_doc: dict[str, Any],
    *,
    firebase_mgr: FirebaseManager,
    settings: Settings,
    custom_comparator: ImageComparator | None = None,
) -> ImageMatchResult:
    """
    Safely compare two public active report images without making Storage objects public.
    Returns explicit unavailable state when images are absent or no visual model is configured.
    """
    if not _is_eligible_public_image_report(lost_doc) or not _is_eligible_public_image_report(found_doc):
        return ImageMatchResult(
            available=False,
            score=None,
            status="missing_image",
        )

    gemini_ready = bool(settings.gemini_api_key.strip())
    vision_ready = bool(settings.google_application_credentials.strip())
    if not (custom_comparator or gemini_ready or vision_ready):
        return ImageMatchResult(
            available=False,
            score=None,
            status="model_not_configured",
            conflict="Visual image matching unavailable: Gemini/Cloud Vision credentials not configured",
        )

    try:
        img_a = _read_validated_private_image_bytes(
            image_id=str(lost_doc["image_id"]),
            firebase_mgr=firebase_mgr,
            settings=settings,
        )
        img_b = _read_validated_private_image_bytes(
            image_id=str(found_doc["image_id"]),
            firebase_mgr=firebase_mgr,
            settings=settings,
        )
    except Exception as exc:
        logger.warning("Private image read skipped during matching: %s", type(exc).__name__)
        return ImageMatchResult(
            available=False,
            score=None,
            status="image_read_unavailable",
        )

    if img_a is None or img_b is None:
        return ImageMatchResult(
            available=False,
            score=None,
            status="invalid_or_missing_image_bytes",
        )

    provider_status = "custom_comparator"
    raw_result: dict[str, Any] | None = None
    if custom_comparator is not None:
        raw_result = await custom_comparator(img_a, img_b)
    elif gemini_ready:
        provider_status = "gemini_vision"
        raw_result = await _gemini_visual_compare(img_a, img_b, settings)
    elif vision_ready:
        provider_status = "cloud_vision_labels"
        raw_result = await _vision_label_compare(img_a, img_b, settings)

    if not isinstance(raw_result, dict) or "similarity" not in raw_result:
        return ImageMatchResult(
            available=False,
            score=None,
            status="provider_unavailable",
            conflict="Visual image similarity could not be computed cleanly",
        )

    try:
        score = max(0.0, min(1.0, float(raw_result["similarity"])))
    except (TypeError, ValueError):
        return ImageMatchResult(available=False, score=None, status="provider_unavailable")

    reason = str(raw_result.get("reason") or "").strip()[:120] or None
    conflict = str(raw_result.get("conflict") or "").strip()[:120] or None
    return ImageMatchResult(
        available=True,
        score=round(score, 4),
        status=provider_status,
        reason=reason,
        conflict=conflict,
    )
