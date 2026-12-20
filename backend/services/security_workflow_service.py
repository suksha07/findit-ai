"""RBAC-enforced domain operations with strict privacy redaction and security auditing."""

from datetime import datetime, timezone
from typing import Any
import uuid

from backend.auth import AuthenticatedUser, UserRole
from backend.config import Settings
from backend.errors import AuthorizationError, ConflictError, InvalidOperationError, NotFoundError
from backend.firebase import FirebaseManager, firebase_manager
from backend.models.items import (
    AdminDecisionRequest,
    ClaimSubmitRequest,
    FoundReportCreate,
    FoundReportUpdate,
    LostReportCreate,
    RecoveryResponseRequest,
    ReportStatus,
    ReportVisibility,
    VerificationAttemptRequest,
)
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger
from backend.services.fraud_service import fraud_service
from backend.services.report_service import report_service


class SecurityWorkflowService:
    """Backend service for RBAC-protected reports, claims, verification, recovery, and admin."""

    LOST_COLLECTION = "lost_reports"
    FOUND_COLLECTION = "found_reports"
    MATCHES_COLLECTION = "matches"
    CLAIMS_COLLECTION = "claims"
    NOTIFICATIONS_COLLECTION = "notifications"
    USERS_COLLECTION = "users"

    def __init__(self, manager: FirebaseManager = firebase_manager) -> None:
        self._manager = manager

    def create_lost_report(
        self,
        *,
        user: AuthenticatedUser,
        payload: LostReportCreate,
        ip_address: str,
    ) -> dict[str, Any]:
        return report_service.create_lost_report(
            user=user,
            payload=payload,
            ip_address=ip_address,
        ).model_dump()

    def create_found_report(
        self,
        *,
        user: AuthenticatedUser,
        payload: FoundReportCreate,
        ip_address: str,
    ) -> dict[str, Any]:
        return report_service.create_found_report(
            user=user,
            payload=payload,
            ip_address=ip_address,
        ).model_dump()

    def list_my_found_reports(self, *, user: AuthenticatedUser) -> list[dict[str, Any]]:
        return [
            item.model_dump()
            for item in report_service.get_user_reports(user=user, report_type="found").items
        ]

    def update_found_report(
        self,
        *,
        user: AuthenticatedUser,
        report_id: str,
        payload: FoundReportUpdate,
        ip_address: str,
    ) -> dict[str, Any]:
        return report_service.update_report(
            user=user,
            report_type="found",
            report_id=report_id,
            payload=payload,
            ip_address=ip_address,
        ).model_dump()

    def list_authorized_matches(self, *, user: AuthenticatedUser) -> list[dict[str, Any]]:
        from backend.services.matching_service import matching_service

        return [item.model_dump() for item in matching_service.list_authorized_matches(user=user).items]

    def submit_claim(
        self,
        *,
        user: AuthenticatedUser,
        payload: ClaimSubmitRequest,
        ip_address: str,
    ) -> dict[str, Any]:
        from backend.services.claim_service import claim_service

        return claim_service.submit_claim(
            user=user,
            payload=payload,
            ip_address=ip_address,
        )

    def list_my_claims(self, *, user: AuthenticatedUser) -> list[dict[str, Any]]:
        from backend.services.claim_service import claim_service

        return claim_service.list_my_claims(user=user)

    def submit_verification_attempt(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: VerificationAttemptRequest,
        ip_address: str,
        settings: Settings,
    ) -> dict[str, Any]:
        from backend.services.verification_service import verification_service

        return verification_service.submit_verification_attempt(
            user=user,
            claim_id=claim_id,
            payload=payload,
            ip_address=ip_address,
            settings=settings,
        )

    def respond_to_recovery(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: RecoveryResponseRequest,
        ip_address: str,
    ) -> dict[str, Any]:
        """Legacy-compatible Finder/Admin recovery coordination delegating to Stage 7 recovery_service."""
        from backend.models.recovery import (
            RecoveryCancelOrDisputeRequest,
            RecoveryConfirmRequest,
            RecoveryScheduleRequest,
        )
        from backend.services.recovery_service import recovery_service

        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        doc = db.collection(self.CLAIMS_COLLECTION).document(clean_id).get()
        if not doc.exists:
            raise NotFoundError("Claim not found.")

        data = doc.to_dict() or {}
        if user.role != UserRole.ADMIN and data.get("finder_uid") != user.uid:
            raise AuthorizationError("Only the item finder or an admin can coordinate this recovery.")

        if payload.action == "confirm_handoff_window":
            scheduled_dt = datetime.now(timezone.utc)
            res = recovery_service.schedule_handoff(
                user=user,
                claim_id=clean_id,
                payload=RecoveryScheduleRequest(
                    handoff_location=payload.safe_location,
                    scheduled_time=scheduled_dt,
                    notes=payload.notes,
                ),
                ip_address=ip_address,
            )
            return {
                "claim_id": clean_id,
                "status": res["status"],
                "safe_location": res.get("handoff_location") or payload.safe_location,
            }
        if payload.action == "request_admin_review":
            res = recovery_service.cancel_or_dispute(
                user=user,
                claim_id=clean_id,
                payload=RecoveryCancelOrDisputeRequest(
                    reason=payload.notes or f"Finder requested admin review near {payload.safe_location}.",
                ),
                mode="dispute",
                ip_address=ip_address,
            )
            return {
                "claim_id": clean_id,
                "status": res["status"],
                "safe_location": res.get("handoff_location") or payload.safe_location,
            }

        res = recovery_service.confirm_handoff(
            user=user,
            claim_id=clean_id,
            payload=RecoveryConfirmRequest(action="confirm_recovered", notes=payload.notes),
            ip_address=ip_address,
        )
        return {
            "claim_id": clean_id,
            "status": res["status"],
            "safe_location": res.get("handoff_location") or payload.safe_location,
        }

    def list_notifications(
        self,
        *,
        user: AuthenticatedUser,
        category: str | None = None,
        unread_only: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        db = self._manager.get_firestore()
        docs = db.collection(self.NOTIFICATIONS_COLLECTION).where("recipient_uid", "==", user.uid).stream()
        items: list[dict[str, Any]] = []
        clean_cat = category.strip().lower() if category else None
        for doc in docs:
            item = doc.to_dict() or {}
            item.setdefault("id", doc.id)
            item.setdefault("read", False)
            if clean_cat and str(item.get("category") or "system").lower() != clean_cat:
                continue
            if unread_only and bool(item.get("read")):
                continue
            items.append(item)
        ordered = sorted(
            items,
            key=lambda entry: str(entry.get("created_at_utc") or ""),
            reverse=True,
        )
        return ordered[: max(1, min(100, limit))]

    def get_notification_summary(self, *, user: AuthenticatedUser) -> dict[str, int]:
        """Return bounded total and unread notification counts strictly scoped to the owner."""
        db = self._manager.get_firestore()
        docs = db.collection(self.NOTIFICATIONS_COLLECTION).where("recipient_uid", "==", user.uid).stream()
        total = 0
        unread = 0
        for doc in docs:
            data = doc.to_dict() or {}
            total += 1
            if not bool(data.get("read", False)):
                unread += 1
        return {"unread_count": unread, "total_count": total}

    def mark_all_notifications_read(self, *, user: AuthenticatedUser) -> dict[str, int]:
        """Mark all unread notifications owned by the authenticated user as read."""
        db = self._manager.get_firestore()
        docs = db.collection(self.NOTIFICATIONS_COLLECTION).where("recipient_uid", "==", user.uid).stream()
        now_iso = datetime.now(timezone.utc).isoformat()
        updated = 0
        for doc in docs:
            data = doc.to_dict() or {}
            if not bool(data.get("read", False)):
                db.collection(self.NOTIFICATIONS_COLLECTION).document(doc.id).update(
                    {"read": True, "read_at_utc": now_iso}
                )
                updated += 1
        return {"updated_count": updated}

    def mark_notification_read(self, *, user: AuthenticatedUser, notification_id: str) -> dict[str, Any]:
        """Mark a notification belonging to the authenticated user as read."""
        clean_id = validate_firestore_id(notification_id, field_name="notification_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.NOTIFICATIONS_COLLECTION).document(clean_id)
        snap = ref.get()
        if not snap.exists:
            raise NotFoundError("Notification not found.")
        data = snap.to_dict() or {}
        if data.get("recipient_uid") != user.uid:
            raise AuthorizationError("You do not have permission to update this notification.")
        read_at = datetime.now(timezone.utc).isoformat()
        ref.update({"read": True, "read_at_utc": read_at})
        data["id"] = str(data.get("id") or snap.id)
        data["read"] = True
        data["read_at_utc"] = read_at
        return data

    def admin_list_reports(self, *, limit: int = 50) -> dict[str, list[dict[str, Any]]]:
        db = self._manager.get_firestore()
        lost = []
        for d in db.collection(self.LOST_COLLECTION).limit(limit).stream():
            item = d.to_dict() or {}
            item.setdefault("report_id", d.id)
            lost.append(item)
        found = []
        for d in db.collection(self.FOUND_COLLECTION).limit(limit).stream():
            item = d.to_dict() or {}
            item.setdefault("report_id", d.id)
            found.append(item)
        return {"lost_reports": lost, "found_reports": found}

    def admin_list_claims(
        self,
        *,
        limit: int = 50,
        status_filter: str | None = None,
    ) -> list[dict[str, Any]]:
        from backend.services.fraud_detection_service import fraud_detection_service

        db = self._manager.get_firestore()
        claims = []
        for d in db.collection(self.CLAIMS_COLLECTION).limit(limit).stream():
            item = d.to_dict() or {}
            item.setdefault("id", d.id)
            if status_filter and item.get("status") != status_filter:
                continue
            claimant_uid = item.get("claimant_uid")
            if claimant_uid:
                item["fraud_risk"] = fraud_detection_service.evaluate_user_risk(uid=str(claimant_uid))
            claims.append(item)
        return sorted(
            claims,
            key=lambda entry: str(entry.get("created_at_utc") or ""),
            reverse=True,
        )

    def admin_decide_claim(
        self,
        *,
        admin_user: AuthenticatedUser,
        claim_id: str,
        payload: AdminDecisionRequest,
        ip_address: str,
    ) -> dict[str, Any]:
        """
        Execute an administrative claim review decision transactionally using the canonical
        Stage 6 state machine (`pending`/`needs_more_information`/`under_review` -> terminal/review).
        """
        from backend.models.claims import ClaimReviewRequest, ClaimStatus, TERMINAL_CLAIM_STATUSES, validate_claim_transition
        from backend.errors import ConflictError
        from backend.services.claim_service import claim_service
        from backend.services.fraud_detection_service import fraud_detection_service
        from backend.services.verification_service import verification_service

        if admin_user.role != UserRole.ADMIN:
            raise AuthorizationError("Administrator access required.")

        if payload.decision in {"approve", "reject"}:
            return verification_service.review_claim(
                reviewer=admin_user,
                claim_id=claim_id,
                payload=ClaimReviewRequest(decision=payload.decision, reason=payload.reason),
                ip_address=ip_address,
            )

        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.CLAIMS_COLLECTION).document(clean_id)

        def _tx_admin_action(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            if not snap.exists:
                raise NotFoundError("Claim not found.")
            data = snap.to_dict() or {}
            current = ClaimStatus(str(data.get("status", ClaimStatus.PENDING.value)))
            if current in TERMINAL_CLAIM_STATUSES:
                raise ConflictError(f"Claim '{clean_id}' is already finalized with status '{current.value}'.")

            now_iso = datetime.now(timezone.utc).isoformat()
            target_status = ClaimStatus.UNDER_REVIEW
            validate_claim_transition(current, target_status)

            flagged = True if payload.decision == "flag_suspicious" else False
            history = list(data.get("history") or [])
            history.append(
                {
                    "from_status": current.value,
                    "to_status": target_status.value,
                    "actor_role": admin_user.role.value,
                    "changed_at_utc": now_iso,
                    "note": f"[{payload.decision}] {payload.reason}",
                }
            )
            updates = {
                "status": target_status.value,
                "flagged_for_review": flagged,
                "reviewed_by": admin_user.uid,
                "review_reason": payload.reason,
                "reviewed_at_utc": now_iso,
                "updated_at_utc": now_iso,
                "history": history,
            }
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = claim_service._run_tx(_tx_admin_action)
        if payload.decision == "flag_suspicious":
            fraud_detection_service._persist_alert(
                alert_type="admin_claim_flagged",
                severity="medium",
                target_uid=str(updated.get("claimant_uid") or ""),
                ip_address=ip_address,
                summary=f"Claim {clean_id} flagged for administrative review.",
                details={"claim_id": clean_id, "reason": payload.reason},
                dedupe_key=f"admin_flag:{clean_id}",
            )
            claim_service.create_notification(
                recipient_uid=updated.get("claimant_uid"),
                event_type="claim_decision",
                title=f"Claim {clean_id} Under Review",
                message=f"Claim {clean_id} is undergoing administrative verification review.",
                target_id=clean_id,
                idempotency_key=f"admin_flag_notif:{clean_id}:{updated.get('updated_at_utc')}",
            )

        audit_logger.record(
            event_type="admin_action",
            actor_uid=admin_user.uid,
            actor_role=admin_user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome=str(updated.get("status")),
            metadata={"decision": payload.decision, "reason": payload.reason},
        )
        return {"claim_id": clean_id, "status": str(updated.get("status")), "flagged_for_review": bool(updated.get("flagged_for_review", False))}

    def admin_list_security_alerts(self, *, limit: int = 50) -> list[dict[str, Any]]:
        db = self._manager.get_firestore()
        alerts = []
        for d in db.collection(fraud_service.ALERTS_COLLECTION).limit(limit).stream():
            item = d.to_dict() or {}
            item.setdefault("id", d.id)
            alerts.append(item)
        return sorted(
            alerts,
            key=lambda entry: str(entry.get("created_at_utc") or ""),
            reverse=True,
        )

    def admin_list_activity_logs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        db = self._manager.get_firestore()
        return [
            d.to_dict() or {}
            for d in db.collection(audit_logger.COLLECTION).limit(limit).stream()
        ]

    def admin_list_users(self, *, limit: int = 50) -> list[dict[str, Any]]:
        db = self._manager.get_firestore()
        users = []
        for doc in db.collection(self.USERS_COLLECTION).limit(limit).stream():
            u = doc.to_dict() or {}
            users.append(
                {
                    "uid": u.get("uid") or doc.id,
                    "display_name": u.get("display_name"),
                    "role": u.get("role"),
                    "email_verified": u.get("email_verified", False),
                }
            )
        return users


workflow_service = SecurityWorkflowService()
