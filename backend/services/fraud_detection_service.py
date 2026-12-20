"""Stage 6 FraudShield: explainable rule-based fraud-risk scoring and human-review alerting."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timezone
import threading
import time
from typing import Any
import uuid

from backend.auth import AuthenticatedUser
from backend.config import Settings, get_settings
from backend.database import COLLECTIONS
from backend.errors import ConfigurationError, NotFoundError
from backend.firebase import FirebaseManager, firebase_manager
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger


# Explicit FraudShield signal weights normalized to an exact 0-100 maximum scale.
RISK_SIGNAL_WEIGHTS: dict[str, int] = {
    "rapid_multi_item_claims": 15,
    "duplicate_claim_attempts": 15,
    "repeated_rejected_claims": 20,
    "high_report_creation_velocity": 10,
    "unauthorized_record_access_attempts": 20,
    "frequent_evidence_modifications": 10,
    "high_verification_or_refresh_frequency": 10,
}
MAX_RISK_SCORE = sum(RISK_SIGNAL_WEIGHTS.values())  # 100


def classify_risk_level(score: int, settings: Settings | None = None) -> str:
    """Map numeric risk score to neutral, non-accusatory review tiers."""
    cfg = settings or get_settings()
    if score >= cfg.fraud_risk_high_threshold:
        return "High risk"
    if score >= cfg.fraud_risk_needs_review_threshold:
        return "Needs review"
    return "Low risk"


class FraudDetectionService:
    """
    Explainable, rule-based FraudShield engine.

    Never automatically bans accounts, rejects claims, or approves ownership solely
    from heuristic risk scores; routes signals strictly to human/admin review.
    """

    ALERTS_COLLECTION = COLLECTIONS["security_alerts"]

    def __init__(self, manager: FirebaseManager | None = None) -> None:
        self._custom_manager = manager
        self._lock = threading.Lock()
        self._claim_targets: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._duplicate_claim_hits: dict[str, deque[float]] = defaultdict(deque)
        self._rejected_claims: dict[str, deque[float]] = defaultdict(deque)
        self._report_bursts: dict[str, deque[float]] = defaultdict(deque)
        self._unauthorized_access_hits: dict[str, deque[float]] = defaultdict(deque)
        self._evidence_edits: dict[str, deque[float]] = defaultdict(deque)
        self._verification_bursts: dict[str, deque[float]] = defaultdict(deque)
        self._alerted_keys: set[str] = set()

    @property
    def _manager(self) -> FirebaseManager:
        if self._custom_manager is not None:
            return self._custom_manager
        from backend.services.fraud_service import fraud_service

        return fraud_service._manager

    @_manager.setter
    def _manager(self, value: FirebaseManager) -> None:
        self._custom_manager = None if value is firebase_manager else value

    def reset(self) -> None:
        """Clear in-memory sliding windows (for isolated tests)."""
        with self._lock:
            self._claim_targets.clear()
            self._duplicate_claim_hits.clear()
            self._rejected_claims.clear()
            self._report_bursts.clear()
            self._unauthorized_access_hits.clear()
            self._evidence_edits.clear()
            self._verification_bursts.clear()
            self._alerted_keys.clear()

    def _persist_alert(
        self,
        *,
        alert_type: str,
        severity: str,
        target_uid: str | None,
        ip_address: str | None,
        summary: str,
        details: dict[str, Any],
        dedupe_key: str | None = None,
    ) -> dict[str, Any]:
        if dedupe_key:
            with self._lock:
                if dedupe_key in self._alerted_keys:
                    return details
                self._alerted_keys.add(dedupe_key)

        alert_id = f"ALT-{uuid.uuid4().hex[:12]}"
        alert = {
            "id": alert_id,
            "alert_type": alert_type,
            "severity": severity,
            "target_uid": target_uid,
            "ip_address": ip_address,
            "summary": summary,
            "details": details,
            "status": "open",
            "requires_human_review": True,
            "auto_ban_applied": False,
            "auto_decision_applied": False,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        try:
            db = self._manager.get_firestore()
            db.collection(self.ALERTS_COLLECTION).document(alert_id).set(alert)
        except ConfigurationError:
            pass
        try:
            import asyncio
            from backend.services.n8n_service import n8n_service

            asyncio.get_running_loop().create_task(
                n8n_service.dispatch_event_background(
                    event_type="admin_security_alert",
                    entity_id=alert_id,
                    dedupe_tag=dedupe_key or alert_id,
                    payload={
                        "alert_id": alert_id,
                        "alert_type": alert_type,
                        "severity": severity,
                        "requires_human_review": True,
                    },
                )
            )
        except RuntimeError:
            pass
        return alert

    def evaluate_user_risk(
        self,
        *,
        uid: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Compute explainable FraudShield risk assessment for an account without auto-punishing."""
        cfg = settings or get_settings()
        now = time.monotonic()
        window_15m = 900.0
        window_1h = 3600.0
        window_24h = 86400.0

        score = 0
        explanations: list[str] = []
        signals: list[str] = []

        with self._lock:
            # 1. Repeated claims against distinct unrelated items in 15m
            claim_q = self._claim_targets[uid]
            while claim_q and claim_q[0][0] < now - window_15m:
                claim_q.popleft()
            distinct_items = len({fid for _, fid in claim_q})
            if distinct_items >= cfg.fraud_claim_velocity_limit:
                score += RISK_SIGNAL_WEIGHTS["rapid_multi_item_claims"]
                signals.append("rapid_multi_item_claims")
                explanations.append(
                    f"Submitted claims against {distinct_items} distinct found items within 15 minutes."
                )

            # 2. Duplicate claim attempts (sliding 1h window)
            dup_q = self._duplicate_claim_hits[uid]
            while dup_q and dup_q[0] < now - window_1h:
                dup_q.popleft()
            dup_count = len(dup_q)
            if dup_count >= 1:
                score += RISK_SIGNAL_WEIGHTS["duplicate_claim_attempts"]
                signals.append("duplicate_claim_attempts")
                explanations.append(f"Detected {dup_count} duplicate active claim submission attempt(s) in the past hour.")

            # 3. Repeated rejected claims (sliding 24h window)
            rej_q = self._rejected_claims[uid]
            while rej_q and rej_q[0] < now - window_24h:
                rej_q.popleft()
            rej_count = len(rej_q)
            if rej_count >= 2:
                score += RISK_SIGNAL_WEIGHTS["repeated_rejected_claims"]
                signals.append("repeated_rejected_claims")
                explanations.append(f"Account has {rej_count} previously rejected ownership claim(s) in 24 hours.")

            # 4. Unusually frequent report creation
            rep_q = self._report_bursts[uid]
            while rep_q and rep_q[0] < now - window_15m:
                rep_q.popleft()
            if len(rep_q) >= cfg.fraud_report_velocity_limit:
                score += RISK_SIGNAL_WEIGHTS["high_report_creation_velocity"]
                signals.append("high_report_creation_velocity")
                explanations.append(f"Created {len(rep_q)} reports within 15 minutes.")

            # 5. Repeated unauthorized claim/evidence access attempts
            unauth_q = self._unauthorized_access_hits[uid]
            while unauth_q and unauth_q[0] < now - window_1h:
                unauth_q.popleft()
            if len(unauth_q) >= cfg.fraud_unauthorized_access_threshold:
                score += RISK_SIGNAL_WEIGHTS["unauthorized_record_access_attempts"]
                signals.append("unauthorized_record_access_attempts")
                explanations.append(
                    f"Recorded {len(unauth_q)} unauthorized claim or private-evidence access attempt(s)."
                )

            # 6. Suspicious frequent edits to ownership evidence
            edit_q = self._evidence_edits[uid]
            while edit_q and edit_q[0] < now - window_15m:
                edit_q.popleft()
            if len(edit_q) >= cfg.fraud_evidence_edit_limit:
                score += RISK_SIGNAL_WEIGHTS["frequent_evidence_modifications"]
                signals.append("frequent_evidence_modifications")
                explanations.append(
                    f"Modified ownership evidence {len(edit_q)} times within 15 minutes."
                )

            # 7. Repeated verification / refresh submission bursts
            ver_q = self._verification_bursts[uid]
            while ver_q and ver_q[0] < now - window_15m:
                ver_q.popleft()
            if len(ver_q) >= 4:
                score += RISK_SIGNAL_WEIGHTS["high_verification_or_refresh_frequency"]
                signals.append("high_verification_or_refresh_frequency")
                explanations.append(
                    f"Performed {len(ver_q)} verification or match-refresh submissions within 15 minutes."
                )

        normalized_score = min(MAX_RISK_SCORE, max(0, score))
        risk_level = classify_risk_level(normalized_score, cfg)
        if not explanations:
            explanations.append("No anomalous claim or verification signals observed.")

        return {
            "risk_score": normalized_score,
            "max_risk_score": MAX_RISK_SCORE,
            "score_scale": f"0-{MAX_RISK_SCORE}",
            "normalization_method": "weighted_signal_sum_100",
            "risk_level": risk_level,
            "signals": signals,
            "explanations": explanations,
            "requires_human_review": risk_level != "Low risk",
            "auto_ban_applied": False,
            "auto_decision_applied": False,
            "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        }

    def record_claim_submission(
        self,
        *,
        uid: str,
        found_report_id: str,
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._claim_targets[uid].append((time.monotonic(), found_report_id))
        risk = self.evaluate_user_risk(uid=uid, settings=settings)
        if risk["risk_level"] != "Low risk":
            self._persist_alert(
                alert_type="fraudshield_claim_risk",
                severity="high" if risk["risk_level"] == "High risk" else "medium",
                target_uid=uid,
                ip_address=ip_address,
                summary=f"FraudShield flagged claim {claim_id} as '{risk['risk_level']}' (requires human review).",
                details={"claim_id": claim_id, "found_report_id": found_report_id, **risk},
                dedupe_key=f"claim_risk:{uid}:{risk['risk_level']}:{claim_id}",
            )
        return risk

    def record_duplicate_claim_attempt(
        self,
        *,
        uid: str,
        found_report_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._duplicate_claim_hits[uid].append(time.monotonic())
        risk = self.evaluate_user_risk(uid=uid, settings=settings)
        self._persist_alert(
            alert_type="duplicate_claim_attempt",
            severity="medium",
            target_uid=uid,
            ip_address=ip_address,
            summary=f"Duplicate claim attempt against found report {found_report_id}.",
            details={"found_report_id": found_report_id, **risk},
        )
        return risk

    def record_rejected_claim(
        self,
        *,
        uid: str,
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._rejected_claims[uid].append(time.monotonic())
        risk = self.evaluate_user_risk(uid=uid, settings=settings)
        if risk["risk_level"] != "Low risk":
            self._persist_alert(
                alert_type="repeated_rejected_claims",
                severity="high" if risk["risk_level"] == "High risk" else "medium",
                target_uid=uid,
                ip_address=ip_address,
                summary=f"Account reached '{risk['risk_level']}' after claim {claim_id} rejection.",
                details={"claim_id": claim_id, **risk},
            )
        return risk

    def record_report_creation(
        self,
        *,
        uid: str,
        report_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._report_bursts[uid].append(time.monotonic())
        risk = self.evaluate_user_risk(uid=uid, settings=settings)
        if "high_report_creation_velocity" in risk["signals"]:
            self._persist_alert(
                alert_type="high_report_creation_velocity",
                severity="medium",
                target_uid=uid,
                ip_address=ip_address,
                summary="Unusually frequent report creation detected (requires human review).",
                details={"latest_report_id": report_id, **risk},
                dedupe_key=f"rep_vel:{uid}",
            )
        return risk

    def record_unauthorized_access_attempt(
        self,
        *,
        uid: str,
        resource_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._unauthorized_access_hits[uid].append(time.monotonic())
        risk = self.evaluate_user_risk(uid=uid, settings=settings)
        if "unauthorized_record_access_attempts" in risk["signals"]:
            self._persist_alert(
                alert_type="unauthorized_claim_or_evidence_access",
                severity="high",
                target_uid=uid,
                ip_address=ip_address,
                summary=f"Repeated unauthorized access attempts involving {resource_id}.",
                details={"resource_id": resource_id, **risk},
                dedupe_key=f"unauth:{uid}:{len(risk['signals'])}",
            )
        return risk

    def record_evidence_edit(
        self,
        *,
        uid: str,
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._evidence_edits[uid].append(time.monotonic())
        risk = self.evaluate_user_risk(uid=uid, settings=settings)
        if "frequent_evidence_modifications" in risk["signals"]:
            self._persist_alert(
                alert_type="suspicious_evidence_modifications",
                severity="medium",
                target_uid=uid,
                ip_address=ip_address,
                summary=f"Frequent ownership evidence modifications on claim {claim_id}.",
                details={"claim_id": claim_id, **risk},
                dedupe_key=f"ev_edit:{uid}:{claim_id}",
            )
        return risk

    def record_verification_or_refresh(
        self,
        *,
        uid: str,
        target_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._verification_bursts[uid].append(time.monotonic())
        return self.evaluate_user_risk(uid=uid, settings=settings)

    def resolve_alert(
        self,
        *,
        admin_user: AuthenticatedUser,
        alert_id: str,
        reason: str,
        ip_address: str,
    ) -> dict[str, Any]:
        """Allow an authorized admin to mark a FraudShield alert reviewed/resolved."""
        clean_id = validate_firestore_id(alert_id, field_name="alert_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.ALERTS_COLLECTION).document(clean_id)
        snap = ref.get()
        if not snap.exists:
            raise NotFoundError(f"Security alert '{clean_id}' not found.")

        now_iso = datetime.now(timezone.utc).isoformat()
        updates = {
            "status": "resolved",
            "resolved_by": admin_user.uid,
            "resolution_reason": reason,
            "resolved_at_utc": now_iso,
        }
        ref.update(updates)
        audit_logger.record(
            event_type="security_alert_resolved",
            actor_uid=admin_user.uid,
            actor_role=admin_user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="resolved",
            metadata={"reason": reason},
        )
        data = snap.to_dict() or {}
        data.update(updates)
        data["id"] = str(data.get("id") or snap.id)
        return data


fraud_detection_service = FraudDetectionService()
