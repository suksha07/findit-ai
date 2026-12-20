"""Stage 6 ownership verification responses, reviewer info requests, and transactional review decisions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.auth import AuthenticatedUser, UserRole
from backend.config import Settings
from backend.database import COLLECTIONS
from backend.errors import AuthorizationError, ConflictError, NotFoundError
from backend.firebase import FirebaseManager, firebase_manager
from backend.models.claims import (
    ClaimRequestInfoPayload,
    ClaimReviewRequest,
    ClaimStatus,
    TERMINAL_CLAIM_STATUSES,
    validate_claim_transition,
)
from backend.models.items import VerificationAttemptRequest
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger
from backend.services.claim_service import claim_service, project_claim_response
from backend.services.fraud_detection_service import fraud_detection_service
from backend.services.fraud_service import fraud_service


class VerificationService:
    """Handles claimant challenge answers, reviewer clarifying questions, and transactional decisions."""

    CLAIMS_COLLECTION = COLLECTIONS["claims"]

    def __init__(self, manager: FirebaseManager | None = None) -> None:
        self._custom_manager = manager

    @property
    def _manager(self) -> FirebaseManager:
        if self._custom_manager is not None:
            return self._custom_manager
        from backend.services.security_workflow_service import workflow_service

        return workflow_service._manager

    @_manager.setter
    def _manager(self, value: FirebaseManager) -> None:
        self._custom_manager = None if value is firebase_manager else value

    def _run_tx(self, fn: Any) -> Any:
        db = self._manager.get_firestore()
        if hasattr(db, "transaction"):
            from firebase_admin import firestore as fb_firestore

            transaction = db.transaction()
            return fb_firestore.transactional(fn)(transaction)
        return fn(None)

    def submit_verification_attempt(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: VerificationAttemptRequest,
        ip_address: str,
        settings: Settings,
    ) -> dict[str, Any]:
        """Record a claimant verification answer with attempt limits and audit redaction."""
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.CLAIMS_COLLECTION).document(clean_id)
        doc = ref.get()
        if not doc.exists:
            raise NotFoundError("Claim not found.")

        data = doc.to_dict() or {}
        if data.get("claimant_uid") != user.uid and user.role != UserRole.ADMIN:
            fraud_detection_service.record_unauthorized_access_attempt(
                uid=user.uid,
                resource_id=clean_id,
                ip_address=ip_address,
                settings=settings,
            )
            raise AuthorizationError("Only the claimant or an admin can submit verification answers.")

        current = ClaimStatus(str(data.get("status", ClaimStatus.PENDING.value)))
        validate_claim_transition(current, ClaimStatus.UNDER_REVIEW)

        attempt_num = fraud_service.check_verification_attempt_limit(
            uid=user.uid,
            claim_id=clean_id,
            ip_address=ip_address,
            settings=settings,
        )
        fraud_detection_service.record_verification_or_refresh(
            uid=user.uid,
            target_id=clean_id,
            ip_address=ip_address,
            settings=settings,
        )

        now_iso = datetime.now(timezone.utc).isoformat()
        existing_ans = list(data.get("verification_answers") or [])
        existing_ans.append(payload.answer)
        history = list(data.get("history") or [])
        history.append(
            {
                "from_status": current.value,
                "to_status": ClaimStatus.UNDER_REVIEW.value,
                "actor_role": user.role.value,
                "changed_at_utc": now_iso,
                "note": f"Verification attempt #{attempt_num} submitted",
            }
        )

        # Update claim status and answer count without ever logging secret answer text
        ref.update(
            {
                "attempt_count": attempt_num,
                "verification_answers": existing_ans,
                "status": ClaimStatus.UNDER_REVIEW.value,
                "history": history,
                "last_attempt_utc": now_iso,
                "updated_at_utc": now_iso,
            }
        )

        claim_service.create_notification(
            recipient_uid=data.get("finder_uid"),
            event_type="verification_submitted",
            title="Verification Response Recorded",
            message=f"Claim {clean_id} has verification response #{attempt_num} ready for review.",
            target_id=clean_id,
        )

        audit_logger.record(
            event_type="verification_outcome",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome=ClaimStatus.UNDER_REVIEW.value,
            metadata={"attempt_number": attempt_num},
        )
        return {
            "claim_id": clean_id,
            "attempt_number": attempt_num,
            "status": ClaimStatus.UNDER_REVIEW.value,
        }

    def request_more_information(
        self,
        *,
        reviewer: AuthenticatedUser,
        claim_id: str,
        payload: ClaimRequestInfoPayload,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Found-report owner or admin requests clarifying information from claimant."""
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.CLAIMS_COLLECTION).document(clean_id)

        def _tx_req(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            if not snap.exists:
                raise NotFoundError(f"Claim '{clean_id}' not found.")
            data = snap.to_dict() or {}
            if reviewer.role != UserRole.ADMIN and data.get("finder_uid") != reviewer.uid:
                raise AuthorizationError(
                    "Only the found report owner or an admin can request additional claim information."
                )

            current = ClaimStatus(str(data.get("status", ClaimStatus.PENDING.value)))
            validate_claim_transition(current, ClaimStatus.NEEDS_MORE_INFORMATION)

            now_iso = datetime.now(timezone.utc).isoformat()
            history = list(data.get("history") or [])
            history.append(
                {
                    "from_status": current.value,
                    "to_status": ClaimStatus.NEEDS_MORE_INFORMATION.value,
                    "actor_role": reviewer.role.value,
                    "changed_at_utc": now_iso,
                    "note": payload.question,
                }
            )
            updates = {
                "status": ClaimStatus.NEEDS_MORE_INFORMATION.value,
                "info_request_question": payload.question,
                "history": history,
                "updated_at_utc": now_iso,
            }
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_req)
        claim_service.create_notification(
            recipient_uid=updated.get("claimant_uid"),
            event_type="claim_info_requested",
            title="Additional Verification Details Requested",
            message=f"Reviewer requested clarification for claim {clean_id}: {payload.question}",
            target_id=clean_id,
            category="claim",
            link_url=f"/verification.html?claim_id={clean_id}",
            idempotency_key=f"info_req:{clean_id}:{updated.get('updated_at_utc')}",
        )
        try:
            import asyncio
            from backend.services.n8n_service import n8n_service

            asyncio.get_running_loop().create_task(
                n8n_service.dispatch_event_background(
                    event_type="claim_info_requested",
                    entity_id=clean_id,
                    dedupe_tag=str(updated.get("updated_at_utc")),
                    payload={
                        "claim_id": clean_id,
                        "found_report_id": updated.get("found_report_id"),
                        "status": "needs_more_information",
                    },
                    settings=settings,
                )
            )
        except RuntimeError:
            pass
        audit_logger.record(
            event_type="claim_info_requested",
            actor_uid=reviewer.uid,
            actor_role=reviewer.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="needs_more_information",
        )
        return project_claim_response(updated, viewer=reviewer, settings=settings).model_dump()

    def review_claim(
        self,
        *,
        reviewer: AuthenticatedUser,
        claim_id: str,
        payload: ClaimReviewRequest,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """
        Transactionally approve or reject a claim (found-report owner or admin only).
        Prevents concurrent review races and never automatically marks any report recovered.
        """
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.CLAIMS_COLLECTION).document(clean_id)
        target_status = ClaimStatus.APPROVED if payload.decision == "approve" else ClaimStatus.REJECTED

        def _tx_review(transaction: Any) -> tuple[dict[str, Any], str]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            if not snap.exists:
                raise NotFoundError(f"Claim '{clean_id}' not found.")
            data = snap.to_dict() or {}
            if reviewer.role != UserRole.ADMIN and data.get("finder_uid") != reviewer.uid:
                raise AuthorizationError(
                    "Only the found report owner or an admin can approve or reject this claim."
                )

            current = ClaimStatus(str(data.get("status", ClaimStatus.PENDING.value)))
            if current in TERMINAL_CLAIM_STATUSES:
                raise ConflictError(
                    f"Claim '{clean_id}' has already been finalized with status '{current.value}'."
                )
            validate_claim_transition(current, target_status)

            now_iso = datetime.now(timezone.utc).isoformat()
            history = list(data.get("history") or [])
            history.append(
                {
                    "from_status": current.value,
                    "to_status": target_status.value,
                    "actor_role": reviewer.role.value,
                    "changed_at_utc": now_iso,
                    "note": payload.reason,
                }
            )
            updates = {
                "status": target_status.value,
                "reviewed_by": reviewer.uid,
                "review_reason": payload.reason,
                "reviewed_at_utc": now_iso,
                "history": history,
                "updated_at_utc": now_iso,
            }
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data, current.value

        updated, prev_status = self._run_tx(_tx_review)

        if target_status == ClaimStatus.REJECTED and updated.get("claimant_uid"):
            fraud_service.record_false_claim_signal(
                uid=str(updated["claimant_uid"]),
                claim_id=clean_id,
                ip_address=ip_address,
            )
            fraud_detection_service.record_rejected_claim(
                uid=str(updated["claimant_uid"]),
                claim_id=clean_id,
                ip_address=ip_address,
                settings=settings,
            )

        if target_status == ClaimStatus.APPROVED:
            from backend.services.recovery_service import recovery_service

            recovery_service.initialize_for_approved_claim(
                claim_data=updated,
                actor_role=reviewer.role.value,
            )

        claim_service.create_notification(
            recipient_uid=updated.get("claimant_uid"),
            event_type="claim_reviewed",
            title=f"Claim {clean_id} {target_status.value.title()}",
            message=(
                f"Your ownership claim {clean_id} was {target_status.value}: {payload.reason}. "
                + ("Use recovery coordination to schedule handoff." if target_status == ClaimStatus.APPROVED else "")
            ),
            target_id=clean_id,
            category="recovery" if target_status == ClaimStatus.APPROVED else "claim",
            link_url=f"/verification.html?claim_id={clean_id}",
            idempotency_key=f"claim_rev:{clean_id}:{target_status.value}",
        )
        try:
            import asyncio
            from backend.services.n8n_service import n8n_service

            asyncio.get_running_loop().create_task(
                n8n_service.dispatch_event_background(
                    event_type="claim_decided",
                    entity_id=clean_id,
                    dedupe_tag=target_status.value,
                    payload={
                        "claim_id": clean_id,
                        "found_report_id": updated.get("found_report_id"),
                        "decision": payload.decision,
                        "status": target_status.value,
                    },
                    settings=settings,
                )
            )
        except RuntimeError:
            pass
        audit_logger.record(
            event_type="claim_reviewed",
            actor_uid=reviewer.uid,
            actor_role=reviewer.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome=target_status.value,
            metadata={
                "from_status": prev_status,
                "decision": payload.decision,
                "reason": payload.reason,
            },
        )
        return project_claim_response(updated, viewer=reviewer, settings=settings).model_dump()


verification_service = VerificationService()
