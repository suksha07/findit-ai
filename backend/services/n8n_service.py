"""Stage 7 authenticated, idempotent n8n webhook dispatcher with strict privacy scrubbing."""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import threading
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from backend.config import Settings, get_settings
from backend.security import sanitize_text_input
from backend.services.audit_service import audit_logger
from backend.services.report_service import _mask_contact_info

logger = logging.getLogger("findit.n8n")

N8NEventType = Literal[
    "lost_report_created",
    "found_report_created",
    "potential_match_found",
    "claim_submitted",
    "claim_info_requested",
    "claim_decided",
    "recovery_handoff_reminder",
    "admin_security_alert",
]

SUPPORTED_N8N_EVENTS: tuple[str, ...] = (
    "lost_report_created",
    "found_report_created",
    "potential_match_found",
    "claim_submitted",
    "claim_info_requested",
    "claim_decided",
    "recovery_handoff_reminder",
    "admin_security_alert",
)

FORBIDDEN_WEBHOOK_KEYS: frozenset[str] = frozenset(
    {
        "private_traits",
        "private_details",
        "private_identifying_details",
        "purchase_details",
        "verification_answers",
        "additional_notes",
        "password",
        "token",
        "id_token",
        "session_cookie",
        "csrf_token",
        "email",
        "phone",
        "latitude",
        "longitude",
        "evidence_image_id",
        "image_id",
        "storage_path",
    }
)


def _scrub_value(value: Any, *, key_name: str = "") -> Any:
    """Recursively remove sensitive keys and mask accidental contact details."""
    if key_name.lower() in FORBIDDEN_WEBHOOK_KEYS:
        return None
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).lower() in FORBIDDEN_WEBHOOK_KEYS:
                continue
            scrubbed = _scrub_value(v, key_name=str(k))
            if scrubbed is not None:
                cleaned[str(k)] = scrubbed
        return cleaned
    if isinstance(value, list):
        return [_scrub_value(item) for item in value[:20]]
    if isinstance(value, str):
        masked = _mask_contact_info(value)
        return sanitize_text_input(masked, field_name=key_name or "webhook_text")[:400]
    return value


def compute_event_id(event_type: str, entity_id: str, dedupe_tag: str = "default") -> str:
    """Generate a deterministic idempotency event_id for n8n workflow deduplication."""
    raw = f"{event_type}:{entity_id}:{dedupe_tag}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:20]
    return f"EVT-{digest}"


def sign_webhook_payload(raw_body: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 signature (`sha256=<hex>`) over exact serialized webhook body."""
    mac = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def verify_webhook_signature(raw_body: bytes, secret: str, signature_header: str) -> bool:
    """Verify an HMAC-SHA256 webhook signature using constant-time comparison."""
    if not secret or not signature_header:
        return False
    expected = sign_webhook_payload(raw_body, secret)
    return hmac.compare_digest(expected, signature_header.strip())


class N8NService:
    """Non-blocking, bounded-retry n8n webhook client that never exposes secrets or private evidence."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._recent_events: deque[str] = deque(maxlen=512)
        self._recent_set: set[str] = set()

    @staticmethod
    def _is_valid_webhook_url(url: str) -> bool:
        parsed = urlparse(url.strip())
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)

    def get_status(self, settings: Settings | None = None) -> dict[str, Any]:
        cfg = settings or get_settings()
        url = cfg.n8n_webhook_url.strip()
        configured = bool(url and self._is_valid_webhook_url(url))
        return {
            "n8n_configured": configured,
            "provider_status": "configured" if configured else "unavailable",
            "hmac_signing_configured": bool(cfg.n8n_api_key.strip()),
            "supported_events": list(SUPPORTED_N8N_EVENTS),
            "note": (
                "Authenticated webhooks are enabled via server-side N8N_WEBHOOK_URL."
                if configured
                else "N8N_WEBHOOK_URL is not configured; core FindIt.AI workflows continue normally without n8n."
            ),
        }

    def _mark_dispatched_if_new(self, event_id: str) -> bool:
        with self._lock:
            if event_id in self._recent_set:
                return False
            if len(self._recent_events) == self._recent_events.maxlen and self._recent_events:
                oldest = self._recent_events.popleft()
                self._recent_set.discard(oldest)
            self._recent_events.append(event_id)
            self._recent_set.add(event_id)
            return True

    def reset_dedupe_cache(self) -> None:
        with self._lock:
            self._recent_events.clear()
            self._recent_set.clear()

    async def dispatch_event(
        self,
        *,
        event_type: str,
        entity_id: str,
        payload: dict[str, Any],
        dedupe_tag: str = "default",
        settings: Settings | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        """
        Dispatch a sanitized, authenticated event envelope to n8n with idempotency and bounded retries.
        Never raises exceptions into application callers and never exposes private traits or secrets.
        """
        cfg = settings or get_settings()
        if event_type not in SUPPORTED_N8N_EVENTS:
            return {"dispatched": False, "status": "unsupported_event", "event_id": None}

        url = cfg.n8n_webhook_url.strip()
        if not url or not self._is_valid_webhook_url(url):
            return {"dispatched": False, "status": "unavailable", "event_id": None}

        event_id = compute_event_id(event_type, entity_id, dedupe_tag)
        if not self._mark_dispatched_if_new(event_id):
            return {"dispatched": False, "status": "duplicate_skipped", "event_id": event_id}

        scrubbed_data = _scrub_value(payload)
        envelope = {
            "event_id": event_id,
            "event_type": event_type,
            "entity_id": sanitize_text_input(str(entity_id), field_name="entity_id"),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "source": "FindIt.AI",
            "payload": scrubbed_data,
        }
        raw_body = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "X-Event-Type": event_type,
            "X-Idempotency-Key": event_id,
        }
        secret = cfg.n8n_api_key.strip()
        if secret:
            headers["X-N8N-API-Key"] = secret
            headers["X-FindIt-Signature"] = sign_webhook_payload(raw_body, secret)

        max_attempts = max(1, cfg.n8n_max_retries + 1)
        last_status: int | str = "error"
        for attempt in range(max_attempts):
            try:
                if http_client is not None:
                    resp = await http_client.post(url, content=raw_body, headers=headers)
                else:
                    async with httpx.AsyncClient(timeout=cfg.n8n_timeout_seconds) as client:
                        resp = await client.post(url, content=raw_body, headers=headers)
                last_status = resp.status_code
                if 200 <= resp.status_code < 300:
                    audit_logger.record(
                        event_type="n8n_webhook_dispatched",
                        actor_uid="system",
                        actor_role="system",
                        ip_address="internal",
                        target_id=entity_id,
                        outcome="success",
                        metadata={"event_type": event_type, "event_id": event_id, "status_code": resp.status_code},
                    )
                    return {"dispatched": True, "status": "delivered", "event_id": event_id, "status_code": resp.status_code}
            except Exception as exc:
                last_status = type(exc).__name__

            if attempt < max_attempts - 1:
                await asyncio.sleep(0.2 * (2**attempt))

        logger.warning(
            "n8n webhook dispatch failed for %s (%s): %s",
            event_type,
            event_id,
            last_status,
        )
        audit_logger.record(
            event_type="n8n_webhook_failed",
            actor_uid="system",
            actor_role="system",
            ip_address="internal",
            target_id=entity_id,
            outcome="failed",
            metadata={"event_type": event_type, "event_id": event_id, "detail": str(last_status)},
        )
        return {"dispatched": False, "status": "failed", "event_id": event_id, "detail": str(last_status)}

    async def dispatch_event_background(
        self,
        *,
        event_type: str,
        entity_id: str,
        payload: dict[str, Any],
        dedupe_tag: str = "default",
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Safe FastAPI BackgroundTasks wrapper guaranteeing no unhandled background exception."""
        try:
            return await self.dispatch_event(
                event_type=event_type,
                entity_id=entity_id,
                payload=payload,
                dedupe_tag=dedupe_tag,
                settings=settings,
            )
        except Exception as exc:
            logger.warning("Background n8n dispatch error for %s: %s", event_type, type(exc).__name__)
            return {"dispatched": False, "status": "error", "event_id": None}

    def schedule_background_event(
        self,
        background_tasks: Any,
        *,
        event_type: str,
        entity_id: str,
        payload: dict[str, Any],
        dedupe_tag: str = "default",
        settings: Settings | None = None,
    ) -> None:
        if background_tasks is None:
            return
        cfg = settings or get_settings()
        if not cfg.n8n_webhook_url.strip():
            return
        background_tasks.add_task(
            self.dispatch_event_background,
            event_type=event_type,
            entity_id=entity_id,
            payload=payload,
            dedupe_tag=dedupe_tag,
            settings=cfg,
        )


n8n_service = N8NService()
