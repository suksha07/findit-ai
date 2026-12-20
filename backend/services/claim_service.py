"""Stage 6 ownership claim lifecycle, private evidence attachment, notifications, and privacy projection."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any, Literal
import uuid

from backend.auth import AuthenticatedUser, UserRole
from backend.config import Settings, get_settings
from backend.database import COLLECTIONS
from backend.errors import AuthorizationError, ConflictError, InvalidOperationError, NotFoundError
from backend.firebase import FirebaseManager, firebase_manager
from backend.models.claims import (
    ClaimAuditHistoryEntry,
    ClaimEvidenceUpdateRequest,
    ClaimResponse,
    ClaimStatus,
    ClaimSubmitRequest,
    ClaimWithdrawRequest,
    validate_claim_transition,
)
from backend.models.reports import ReportStatus, ReportVisibility
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger
from backend.services.fraud_detection_service import fraud_detection_service
from backend.services.storage_service import storage_service


def project_claim_response(
    data: dict[str, Any],
    *,
    viewer: AuthenticatedUser,
    settings: Settings | None = None,
) -> ClaimResponse:
    """
    Build a privacy-enforced ClaimResponse for an authorized claimant, finder reviewer, or admin.
    Never exposes found_report.private_details (expected answer) or admin-only FraudShield scores
    to ordinary claimants/finders.
    """
    claimant_uid = str(data.get("claimant_uid") or "")
    finder_uid = str(data.get("finder_uid") or "")
    is_admin = viewer.role == UserRole.ADMIN
    raw_history = data.get("history") or []
    history = [
        ClaimAuditHistoryEntry(
            from_status=str(h.get("from_status", "")),
            to_status=str(h.get("to_status", "")),
            actor_role=str(h.get("actor_role", "")),
            changed_at_utc=str(h.get("changed_at_utc", "")),
            note=h.get("note"),
        )
        for h in raw_history
    ]

    fraud_risk: dict[str, Any] | None = None
    if is_admin and claimant_uid:
        fraud_risk = fraud_detection_service.evaluate_user_risk(uid=claimant_uid, settings=settings)

    return ClaimResponse(
        id=str(data.get("id") or ""),
        found_report_id=str(data.get("found_report_id") or ""),
        lost_report_id=data.get("lost_report_id"),
        status=str(data.get("status") or ClaimStatus.PENDING.value),
        attempt_count=int(data.get("attempt_count") or 0),
        statement=data.get("statement"),
        distinctive_characteristics=data.get("distinctive_characteristics"),
        purchase_details=data.get("purchase_details"),
        approximate_purchase_date=data.get("approximate_purchase_date"),
        private_identifying_details=data.get("private_identifying_details"),
        additional_notes=data.get("additional_notes"),
        verification_answers=list(data.get("verification_answers") or []) or None,
        has_evidence_image=bool(data.get("evidence_image_id")),
        info_request_question=data.get("info_request_question"),
        review_reason=data.get("review_reason"),
        safe_location=data.get("safe_location"),
        is_claimant=(claimant_uid == viewer.uid),
        is_finder=(finder_uid == viewer.uid),
        history=history,
        created_at_utc=data.get("created_at_utc"),
        updated_at_utc=data.get("updated_at_utc"),
        fraud_risk=fraud_risk,
    )


class ClaimService:
    """Manages ownership claims, private evidence attachment, withdrawal, and user-scoped listing."""

    CLAIMS_COLLECTION = COLLECTIONS["claims"]
    LOST_COLLECTION = COLLECTIONS["lost_reports"]
    FOUND_COLLECTION = COLLECTIONS["found_reports"]
    NOTIFICATIONS_COLLECTION = COLLECTIONS["notifications"]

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

    def create_notification(
        self,
        *,
        recipient_uid: str | None,
        event_type: str,
        title: str,
        message: str,
        target_id: str | None = None,
        category: str | None = None,
        link_url: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any] | None:
        """
        Persist an authorization-scoped notification document in Firestore.
        When `idempotency_key` is supplied, uses a deterministic document key so
        background retries never create duplicate notifications.
        """
        if not recipient_uid:
            return None
        db = self._manager.get_firestore()
        if idempotency_key:
            digest = hashlib.sha256(f"{recipient_uid}:{idempotency_key}".encode("utf-8")).hexdigest()[:16]
            notif_id = f"NTF-{digest}"
            ref = db.collection(self.NOTIFICATIONS_COLLECTION).document(notif_id)
            snap = ref.get()
            if snap.exists:
                existing = snap.to_dict() or {}
                existing.setdefault("id", notif_id)
                return existing
        else:
            notif_id = f"NTF-{uuid.uuid4().hex[:12]}"
            ref = db.collection(self.NOTIFICATIONS_COLLECTION).document(notif_id)

        resolved_category = category or self._infer_notification_category(event_type)
        resolved_link = link_url or self._infer_notification_link(event_type, target_id)
        record = {
            "id": notif_id,
            "recipient_uid": str(recipient_uid),
            "event_type": event_type,
            "category": resolved_category,
            "title": title,
            "message": message,
            "target_id": target_id,
            "link_url": resolved_link,
            "idempotency_key": idempotency_key,
            "read": False,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        ref.set(record)
        return record

    @staticmethod
    def _infer_notification_category(event_type: str) -> str:
        if "match" in event_type:
            return "match"
        if "recovery" in event_type or "handoff" in event_type:
            return "recovery"
        if "claim" in event_type or "verification" in event_type:
            return "claim"
        if "alert" in event_type or "security" in event_type or "fraud" in event_type:
            return "security"
        return "system"

    @staticmethod
    def _infer_notification_link(event_type: str, target_id: str | None) -> str | None:
        if not target_id:
            return None
        if target_id.startswith("MTH-"):
            return f"/matches.html?match_id={target_id}"
        if target_id.startswith("CLM-") or "claim" in event_type or "recovery" in event_type or "handoff" in event_type:
            return f"/verification.html?claim_id={target_id}"
        if target_id.startswith("LST-"):
            return f"/item-detail.html?type=lost&id={target_id}"
        if target_id.startswith("FND-"):
            return f"/item-detail.html?type=found&id={target_id}"
        return None

    def _run_tx(self, fn: Any) -> Any:
        db = self._manager.get_firestore()
        if hasattr(db, "transaction"):
            from firebase_admin import firestore as fb_firestore

            transaction = db.transaction()
            return fb_firestore.transactional(fn)(transaction)
        return fn(None)

    def _assert_claim_authorized(
        self,
        *,
        user: AuthenticatedUser,
        claim_data: dict[str, Any],
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> None:
        is_participant = user.uid in {claim_data.get("claimant_uid"), claim_data.get("finder_uid")}
        if user.role != UserRole.ADMIN and not is_participant:
            fraud_detection_service.record_unauthorized_access_attempt(
                uid=user.uid,
                resource_id=claim_id,
                ip_address=ip_address,
                settings=settings,
            )
            audit_logger.record(
                event_type="unauthorized_claim_access",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                target_id=claim_id,
                outcome="denied",
            )
            raise AuthorizationError("You do not have permission to access this ownership claim.")

    def submit_claim(
        self,
        *,
        user: AuthenticatedUser,
        payload: ClaimSubmitRequest,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Submit a validated Stage 6 ownership claim linking lost/found reports and private evidence."""
        cfg = settings or get_settings()
        db = self._manager.get_firestore()
        found_doc = db.collection(self.FOUND_COLLECTION).document(payload.found_report_id).get()
        if not found_doc.exists:
            raise NotFoundError("Referenced found report does not exist.")

        found_data = found_doc.to_dict() or {}
        if (
            found_data.get("visibility") == ReportVisibility.PRIVATE.value
            and found_data.get("owner_uid") != user.uid
            and user.role != UserRole.ADMIN
        ):
            raise AuthorizationError("You do not have permission to claim a private report.")

        if str(found_data.get("status", ReportStatus.ACTIVE.value)) != ReportStatus.ACTIVE.value:
            raise InvalidOperationError("Ownership claims can only be submitted on active found reports.")

        if found_data.get("owner_uid") == user.uid and user.role != UserRole.ADMIN:
            raise InvalidOperationError("You cannot submit an ownership claim on your own found report.")

        if payload.lost_report_id:
            lost_doc = db.collection(self.LOST_COLLECTION).document(payload.lost_report_id).get()
            if not lost_doc.exists:
                raise NotFoundError("Referenced lost report does not exist.")
            lost_data = lost_doc.to_dict() or {}
            if lost_data.get("owner_uid") != user.uid and user.role != UserRole.ADMIN:
                raise AuthorizationError("You can only link a lost report that belongs to your account.")

        if payload.evidence_image_id:
            storage_service.assert_user_owns_image(
                user=user,
                image_id=payload.evidence_image_id,
                ip_address=ip_address,
            )

        # Prevent duplicate open claims on the same found report (or lost+found pair)
        existing_claims = (
            db.collection(self.CLAIMS_COLLECTION)
            .where("claimant_uid", "==", user.uid)
            .where("found_report_id", "==", payload.found_report_id)
            .stream()
        )
        for existing in existing_claims:
            edata = existing.to_dict() or {}
            if edata.get("status") not in {ClaimStatus.REJECTED.value, ClaimStatus.WITHDRAWN.value}:
                fraud_detection_service.record_duplicate_claim_attempt(
                    uid=user.uid,
                    found_report_id=payload.found_report_id,
                    ip_address=ip_address,
                    settings=cfg,
                )
                raise ConflictError("You already have an active claim submitted for this found report.")

        now_iso = datetime.now(timezone.utc).isoformat()
        claim_id = f"CLM-{uuid.uuid4().hex[:12]}"
        finder_uid = found_data.get("owner_uid")

        initial_status = ClaimStatus.PENDING.value
        claim_record: dict[str, Any] = {
            "id": claim_id,
            "claimant_uid": user.uid,
            "finder_uid": finder_uid,
            "found_report_id": payload.found_report_id,
            "lost_report_id": payload.lost_report_id,
            "statement": payload.statement,
            "distinctive_characteristics": payload.distinctive_characteristics,
            "purchase_details": payload.purchase_details,
            "approximate_purchase_date": (
                payload.approximate_purchase_date.isoformat() if payload.approximate_purchase_date else None
            ),
            "private_identifying_details": payload.private_identifying_details,
            "additional_notes": None,
            "verification_answers": list(payload.verification_answers or []),
            "evidence_image_id": payload.evidence_image_id,
            "info_request_question": None,
            "review_reason": None,
            "safe_location": None,
            "status": initial_status,
            "attempt_count": 0,
            "history": [
                {
                    "from_status": "none",
                    "to_status": initial_status,
                    "actor_role": user.role.value,
                    "changed_at_utc": now_iso,
                    "note": "Initial ownership claim submitted",
                }
            ],
            "created_at_utc": now_iso,
            "updated_at_utc": now_iso,
        }
        db.collection(self.CLAIMS_COLLECTION).document(claim_id).set(claim_record)

        if payload.evidence_image_id:
            storage_service.bind_image_to_claim(
                image_id=payload.evidence_image_id,
                claim_id=claim_id,
                claimant_uid=user.uid,
                finder_uid=str(finder_uid) if finder_uid else None,
            )

        risk_summary = fraud_detection_service.record_claim_submission(
            uid=user.uid,
            found_report_id=payload.found_report_id,
            claim_id=claim_id,
            ip_address=ip_address,
            settings=cfg,
        )

        self.create_notification(
            recipient_uid=finder_uid,
            event_type="claim_submitted",
            title="New Ownership Claim Received",
            message=f"An ownership claim ({claim_id}) was submitted for found report {payload.found_report_id}.",
            target_id=claim_id,
            category="claim",
            link_url=f"/verification.html?claim_id={claim_id}",
            idempotency_key=f"claim_sub:{claim_id}",
        )
        try:
            import asyncio
            from backend.services.n8n_service import n8n_service

            loop = asyncio.get_running_loop()
            loop.create_task(
                n8n_service.dispatch_event_background(
                    event_type="claim_submitted",
                    entity_id=claim_id,
                    dedupe_tag="submitted",
                    payload={
                        "claim_id": claim_id,
                        "found_report_id": payload.found_report_id,
                        "status": initial_status,
                        "risk_level": risk_summary["risk_level"],
                    },
                    settings=cfg,
                )
            )
        except RuntimeError:
            pass

        audit_logger.record(
            event_type="claim_submitted",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=claim_id,
            outcome="success",
            metadata={
                "found_report_id": payload.found_report_id,
                "has_evidence_image": bool(payload.evidence_image_id),
                "risk_level": risk_summary["risk_level"],
            },
        )
        return project_claim_response(claim_record, viewer=user, settings=cfg).model_dump()

    def list_my_claims(
        self,
        *,
        user: AuthenticatedUser,
        status_filter: str | None = None,
        settings: Settings | None = None,
    ) -> list[dict[str, Any]]:
        """List ownership claims where the authenticated user is claimant or finder reviewer."""
        db = self._manager.get_firestore()
        claimant_docs = list(
            db.collection(self.CLAIMS_COLLECTION).where("claimant_uid", "==", user.uid).limit(50).stream()
        )
        finder_docs = list(
            db.collection(self.CLAIMS_COLLECTION).where("finder_uid", "==", user.uid).limit(50).stream()
        )

        by_id: dict[str, dict[str, Any]] = {}
        for snap in [*claimant_docs, *finder_docs]:
            data = snap.to_dict() or {}
            cid = str(data.get("id") or snap.id)
            data["id"] = cid
            if status_filter and data.get("status") != status_filter:
                continue
            by_id[cid] = project_claim_response(data, viewer=user, settings=settings).model_dump()

        return sorted(
            by_id.values(),
            key=lambda item: str(item.get("created_at_utc") or ""),
            reverse=True,
        )

    def get_claim_by_id(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Retrieve claim details strictly for claimant, finder reviewer, or admin."""
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        snap = db.collection(self.CLAIMS_COLLECTION).document(clean_id).get()
        if not snap.exists:
            raise NotFoundError(f"Claim '{clean_id}' not found.")

        data = snap.to_dict() or {}
        data["id"] = str(data.get("id") or snap.id)
        self._assert_claim_authorized(
            user=user,
            claim_data=data,
            claim_id=clean_id,
            ip_address=ip_address,
            settings=settings,
        )
        return project_claim_response(data, viewer=user, settings=settings).model_dump()

    def get_claim_evidence_image_url(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Deliver 5-min signed URL for private claim evidence image strictly to authorized reviewers."""
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        snap = db.collection(self.CLAIMS_COLLECTION).document(clean_id).get()
        if not snap.exists:
            raise NotFoundError(f"Claim '{clean_id}' not found.")
        data = snap.to_dict() or {}
        data["id"] = str(data.get("id") or snap.id)

        is_participant = user.uid in {data.get("claimant_uid"), data.get("finder_uid")}
        if user.role != UserRole.ADMIN and not is_participant:
            fraud_detection_service.record_unauthorized_access_attempt(
                uid=user.uid,
                resource_id=f"{clean_id}:evidence",
                ip_address=ip_address,
                settings=settings,
            )
        return storage_service.get_claim_evidence_image_access(
            user=user,
            claim_data=data,
            ip_address=ip_address,
        )

    def update_claim_evidence(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: ClaimEvidenceUpdateRequest,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Allow claimant to attach additional ownership evidence and move claim to `under_review`."""
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        if payload.evidence_image_id:
            storage_service.assert_user_owns_image(
                user=user,
                image_id=payload.evidence_image_id,
                ip_address=ip_address,
            )

        db = self._manager.get_firestore()
        ref = db.collection(self.CLAIMS_COLLECTION).document(clean_id)

        def _tx_update(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            if not snap.exists:
                raise NotFoundError(f"Claim '{clean_id}' not found.")
            data = snap.to_dict() or {}
            if data.get("claimant_uid") != user.uid and user.role != UserRole.ADMIN:
                raise AuthorizationError("Only the claimant or an admin can update claim evidence.")

            current = ClaimStatus(str(data.get("status", ClaimStatus.PENDING.value)))
            target = ClaimStatus.UNDER_REVIEW
            validate_claim_transition(current, target)

            now_iso = datetime.now(timezone.utc).isoformat()
            updates: dict[str, Any] = {
                "status": target.value,
                "updated_at_utc": now_iso,
            }
            if payload.distinctive_characteristics is not None:
                updates["distinctive_characteristics"] = payload.distinctive_characteristics
            if payload.purchase_details is not None:
                updates["purchase_details"] = payload.purchase_details
            if payload.approximate_purchase_date is not None:
                updates["approximate_purchase_date"] = payload.approximate_purchase_date.isoformat()
            if payload.private_identifying_details is not None:
                updates["private_identifying_details"] = payload.private_identifying_details
            if payload.additional_notes is not None:
                updates["additional_notes"] = payload.additional_notes
            if payload.verification_answers is not None:
                existing_ans = list(data.get("verification_answers") or [])
                updates["verification_answers"] = existing_ans + list(payload.verification_answers)
            if payload.evidence_image_id is not None:
                updates["evidence_image_id"] = payload.evidence_image_id

            history = list(data.get("history") or [])
            history.append(
                {
                    "from_status": current.value,
                    "to_status": target.value,
                    "actor_role": user.role.value,
                    "changed_at_utc": now_iso,
                    "note": "Ownership evidence updated by claimant",
                }
            )
            updates["history"] = history

            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_update)
        if payload.evidence_image_id:
            storage_service.bind_image_to_claim(
                image_id=payload.evidence_image_id,
                claim_id=clean_id,
                claimant_uid=str(updated.get("claimant_uid")),
                finder_uid=str(updated.get("finder_uid")) if updated.get("finder_uid") else None,
            )

        fraud_detection_service.record_evidence_edit(
            uid=user.uid,
            claim_id=clean_id,
            ip_address=ip_address,
            settings=settings,
        )
        self.create_notification(
            recipient_uid=updated.get("finder_uid"),
            event_type="claim_evidence_updated",
            title="New Ownership Evidence Submitted",
            message=f"Claim {clean_id} now has updated ownership evidence ready for review.",
            target_id=clean_id,
        )
        audit_logger.record(
            event_type="claim_evidence_updated",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="under_review",
        )
        return project_claim_response(updated, viewer=user, settings=settings).model_dump()

    def withdraw_claim(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: ClaimWithdrawRequest,
        ip_address: str,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """Allow claimant to transactionally withdraw an eligible non-terminal claim."""
        clean_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.CLAIMS_COLLECTION).document(clean_id)

        def _tx_withdraw(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            if not snap.exists:
                raise NotFoundError(f"Claim '{clean_id}' not found.")
            data = snap.to_dict() or {}
            if data.get("claimant_uid") != user.uid and user.role != UserRole.ADMIN:
                raise AuthorizationError("Only the claimant or an admin can withdraw this claim.")

            current = ClaimStatus(str(data.get("status", ClaimStatus.PENDING.value)))
            validate_claim_transition(current, ClaimStatus.WITHDRAWN)

            now_iso = datetime.now(timezone.utc).isoformat()
            history = list(data.get("history") or [])
            history.append(
                {
                    "from_status": current.value,
                    "to_status": ClaimStatus.WITHDRAWN.value,
                    "actor_role": user.role.value,
                    "changed_at_utc": now_iso,
                    "note": payload.reason or "Claim withdrawn by claimant",
                }
            )
            updates = {
                "status": ClaimStatus.WITHDRAWN.value,
                "review_reason": payload.reason or "Withdrawn by claimant",
                "history": history,
                "updated_at_utc": now_iso,
            }
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_withdraw)
        self.create_notification(
            recipient_uid=updated.get("finder_uid"),
            event_type="claim_withdrawn",
            title="Ownership Claim Withdrawn",
            message=f"Claim {clean_id} for found report {updated.get('found_report_id')} was withdrawn.",
            target_id=clean_id,
        )
        audit_logger.record(
            event_type="claim_withdrawn",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="withdrawn",
        )
        return project_claim_response(updated, viewer=user, settings=settings).model_dump()


claim_service = ClaimService()
