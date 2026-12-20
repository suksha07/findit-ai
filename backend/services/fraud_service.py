"""Fraud detection, verification attempt limiting, and admin alert generation."""

from collections import defaultdict, deque
from datetime import datetime, timezone
import hashlib
import threading
import time
from typing import Any

from backend.config import Settings, get_settings
from backend.errors import ConfigurationError, RateLimitError
from backend.firebase import FirebaseManager, firebase_manager
from backend.services.audit_service import audit_logger


class FraudProtectionService:
    """
    Monitors authentication, report, claim, and verification anomalies.
    Never automatically bans users based solely on AI/heuristic signals;
    always routes alerts to `security_alerts` with `requires_human_review=True`.
    """

    ALERTS_COLLECTION = "security_alerts"

    def __init__(self, manager: FirebaseManager = firebase_manager) -> None:
        self._manager = manager
        self._lock = threading.Lock()
        self._failed_logins: dict[str, deque[float]] = defaultdict(deque)
        self._verification_attempts: dict[str, deque[float]] = defaultdict(deque)
        self._recent_reports: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._false_claims: dict[str, int] = defaultdict(int)

    def reset(self) -> None:
        """Reset in-memory sliding windows (useful for isolated tests)."""
        with self._lock:
            self._failed_logins.clear()
            self._verification_attempts.clear()
            self._recent_reports.clear()
            self._false_claims.clear()
        from backend.services.fraud_detection_service import fraud_detection_service

        fraud_detection_service.reset()

    def _create_admin_alert(
        self,
        *,
        alert_type: str,
        severity: str,
        target_uid: str | None,
        ip_address: str | None,
        summary: str,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        alert = {
            "alert_type": alert_type,
            "severity": severity,
            "target_uid": target_uid,
            "ip_address": ip_address,
            "summary": summary,
            "details": details,
            "status": "open",
            "requires_human_review": True,
            "auto_ban_applied": False,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        try:
            db = self._manager.get_firestore()
            db.collection(self.ALERTS_COLLECTION).add(alert)
        except ConfigurationError:
            pass
        return alert

    def record_failed_login(
        self,
        *,
        email_hash: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any] | None:
        """Track failed logins per IP/account hash and emit an admin alert on bursts."""
        cfg = settings or get_settings()
        now = time.monotonic()
        window = 900.0  # 15-minute window
        key = f"{ip_address}:{email_hash}"

        with self._lock:
            bucket = self._failed_logins[key]
            while bucket and bucket[0] < now - window:
                bucket.popleft()
            bucket.append(now)
            count = len(bucket)

        if count >= cfg.failed_login_alert_threshold:
            alert = self._create_admin_alert(
                alert_type="unusual_login_behavior",
                severity="medium",
                target_uid=None,
                ip_address=ip_address,
                summary=f"Repeated failed login attempts detected ({count} in 15m).",
                details={"account_digest": email_hash, "attempt_count": count},
            )
            audit_logger.record(
                event_type="unusual_login_flagged",
                ip_address=ip_address,
                outcome="flagged",
                metadata={"attempt_count": count},
            )
            return alert
        return None

    def check_verification_attempt_limit(
        self,
        *,
        uid: str,
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> int:
        """Enforce maximum verification attempts per user+claim within a 1-hour window."""
        cfg = settings or get_settings()
        now = time.monotonic()
        window = 3600.0
        key = f"{uid}:{claim_id}"

        with self._lock:
            bucket = self._verification_attempts[key]
            while bucket and bucket[0] < now - window:
                bucket.popleft()
            if len(bucket) >= cfg.max_verification_attempts:
                self._create_admin_alert(
                    alert_type="verification_attempt_limit_exceeded",
                    severity="high",
                    target_uid=uid,
                    ip_address=ip_address,
                    summary=f"Verification attempt limit reached for claim {claim_id}.",
                    details={"claim_id": claim_id, "attempts": len(bucket)},
                )
                raise RateLimitError(
                    "Maximum verification attempts reached for this claim. Flagged for admin review.",
                    retry_after=3600,
                )
            bucket.append(now)
            return len(bucket)

    def record_false_claim_signal(
        self,
        *,
        uid: str,
        claim_id: str,
        ip_address: str,
    ) -> dict[str, Any] | None:
        """Track repeated rejected/failed claims and notify admin after threshold."""
        with self._lock:
            self._false_claims[uid] += 1
            count = self._false_claims[uid]

        if count >= 3:
            return self._create_admin_alert(
                alert_type="repeated_false_claims",
                severity="high",
                target_uid=uid,
                ip_address=ip_address,
                summary=f"User accumulated {count} failed/rejected claim attempts (requires human review).",
                details={"claim_id": claim_id, "failed_claim_count": count},
            )
        return None

    def check_duplicate_report(
        self,
        *,
        uid: str,
        title: str,
        location: str,
        category: str,
        ip_address: str,
    ) -> dict[str, Any] | None:
        """Detect suspicious near-duplicate report submissions by the same user."""
        fingerprint = hashlib.sha256(
            f"{category.lower()}|{title.strip().lower()}|{location.strip().lower()}".encode("utf-8")
        ).hexdigest()[:16]
        now = time.monotonic()
        window = 1800.0  # 30 minutes

        with self._lock:
            bucket = self._recent_reports[uid]
            while bucket and bucket[0][0] < now - window:
                bucket.popleft()
            matches = sum(1 for _, fp in bucket if fp == fingerprint)
            bucket.append((now, fingerprint))

        if matches >= 1:
            return self._create_admin_alert(
                alert_type="suspicious_duplicate_report",
                severity="medium",
                target_uid=uid,
                ip_address=ip_address,
                summary="Suspicious duplicate report pattern detected within 30 minutes.",
                details={"fingerprint": fingerprint, "duplicate_count": matches + 1},
            )
        return None


fraud_service = FraudProtectionService()
