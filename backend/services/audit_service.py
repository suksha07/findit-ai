"""Security activity logging with strict redaction of sensitive fields."""

from datetime import datetime, timezone
import logging
from typing import Any

from backend.errors import ConfigurationError
from backend.firebase import FirebaseManager, firebase_manager

logger = logging.getLogger("findit.security_audit")

SENSITIVE_KEYS = {
    "password",
    "confirm_password",
    "token",
    "id_token",
    "refresh_token",
    "authorization",
    "secret",
    "answer",
    "verification_answer",
    "private_traits",
    "private_details",
    "csrf_token",
}


def redact_sensitive_fields(data: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively remove passwords, tokens, and secret verification answers before logging."""
    if not data:
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        if key.lower() in SENSITIVE_KEYS:
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, dict):
            cleaned[key] = redact_sensitive_fields(value)
        elif isinstance(value, list):
            cleaned[key] = [
                redact_sensitive_fields(item) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            cleaned[key] = value
    return cleaned


class SecurityAuditLogger:
    """Records security activity events to Firestore (when configured) and structured logs."""

    COLLECTION = "security_activity_logs"

    def __init__(self, manager: FirebaseManager = firebase_manager) -> None:
        self._manager = manager

    def record(
        self,
        *,
        event_type: str,
        actor_uid: str | None = None,
        actor_role: str | None = None,
        ip_address: str | None = None,
        outcome: str = "success",
        target_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist a redacted security activity log record."""
        entry = {
            "event_type": event_type,
            "actor_uid": actor_uid,
            "actor_role": actor_role,
            "ip_address": ip_address,
            "outcome": outcome,
            "target_id": target_id,
            "metadata": redact_sensitive_fields(metadata),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

        logger.info(
            "SECURITY_AUDIT | event=%s | uid=%s | role=%s | outcome=%s | target=%s",
            event_type,
            actor_uid or "anonymous",
            actor_role or "none",
            outcome,
            target_id or "-",
        )

        try:
            db = self._manager.get_firestore()
            db.collection(self.COLLECTION).add(entry)
        except ConfigurationError:
            # Firestore is not configured yet in Stage 1/unconfigured env; structured log still recorded.
            pass
        except Exception as exc:  # pragma: no cover - defensive guard around Firestore write
            logger.warning("Failed to persist security audit event to Firestore: %s", exc)

        return entry


audit_logger = SecurityAuditLogger()
