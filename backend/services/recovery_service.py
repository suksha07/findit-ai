"""Stage 7 transactional recovery tracking service for approved ownership claims."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import BackgroundTasks

from backend.auth import AuthenticatedUser, UserRole
from backend.config import Settings, get_settings
from backend.database import COLLECTIONS
from backend.errors import AuthorizationError, ConflictError, InvalidOperationError, NotFoundError
from backend.firebase import FirebaseManager, firebase_manager
from backend.models.claims import ClaimStatus
from backend.models.recovery import (
    RecoveryCancelOrDisputeRequest,
    RecoveryConfirmRequest,
    RecoveryResolveDisputeRequest,
    RecoveryResponse,
    RecoveryScheduleRequest,
    RecoveryStatus,
    TERMINAL_RECOVERY_STATUSES,
    validate_recovery_transition,
)
from backend.models.reports import ReportStatus
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger
from backend.services.fraud_detection_service import fraud_detection_service


def _to_recovery_response(data: dict[str, Any]) -> RecoveryResponse:
    return RecoveryResponse(
        recovery_id=str(data.get("recovery_id") or data.get("id") or ""),
        claim_id=str(data.get("claim_id") or ""),
        found_report_id=str(data.get("found_report_id") or ""),
        lost_report_id=data.get("lost_report_id"),
        status=RecoveryStatus(str(data.get("status") or RecoveryStatus.AWAITING_HANDOFF.value)),
        handoff_location=data.get("handoff_location"),
        scheduled_time_utc=data.get("scheduled_time_utc"),
        notes=data.get("notes"),
        claimant_confirmed=bool(data.get("claimant_confirmed", False)),
        finder_confirmed=bool(data.get("finder_confirmed", False)),
        admin_confirmed=bool(data.get("admin_confirmed", False)),
        dispute_reason=data.get("dispute_reason"),
        cancellation_reason=data.get("cancellation_reason"),
        timeline=list(data.get("timeline") or []),
        created_at_utc=str(data.get("created_at_utc") or ""),
        updated_at_utc=str(data.get("updated_at_utc") or ""),
    )


class RecoveryService:
    """Manages post-approval handoff scheduling, dual-party confirmation, cancellation, and disputes."""

    COLLECTION = COLLECTIONS["recoveries"]
    CLAIMS_COLLECTION = COLLECTIONS["claims"]

    def __init__(self, manager: FirebaseManager | None = None) -> None:
        self._custom_manager = manager

    @property
    def _manager(self) -> FirebaseManager:
        if self._custom_manager is not None:
            return self._custom_manager
        from backend.services.claim_service import claim_service

        return claim_service._manager

    @_manager.setter
    def _manager(self, value: FirebaseManager) -> None:
        self._custom_manager = None if value is firebase_manager else value

    @staticmethod
    def recovery_doc_id(claim_id: str) -> str:
        return f"REC-{claim_id}"

    def _run_tx(self, fn: Any) -> Any:
        db = self._manager.get_firestore()
        if hasattr(db, "transaction"):
            from firebase_admin import firestore as fb_firestore

            transaction = db.transaction()
            return fb_firestore.transactional(fn)(transaction)
        return fn(None)

    def _assert_participant_or_admin(
        self,
        *,
        user: AuthenticatedUser,
        record: dict[str, Any],
        target_id: str,
        ip_address: str,
    ) -> str:
        """Verify viewer is claimant, finder, or admin; return actor role tag."""
        is_claimant = user.uid == record.get("claimant_uid")
        is_finder = user.uid == record.get("finder_uid")
        if user.role != UserRole.ADMIN and not (is_claimant or is_finder):
            fraud_detection_service.record_unauthorized_access_attempt(
                uid=user.uid,
                resource_id=target_id,
                ip_address=ip_address,
            )
            audit_logger.record(
                event_type="unauthorized_recovery_access",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                target_id=target_id,
                outcome="denied",
            )
            raise AuthorizationError("You do not have permission to access this recovery workflow.")
        if user.role == UserRole.ADMIN and not (is_claimant or is_finder):
            return "admin"
        return "claimant" if is_claimant else "finder"

    def initialize_for_approved_claim(self, *, claim_data: dict[str, Any], actor_role: str = "reviewer") -> dict[str, Any]:
        """Idempotently initialize an `awaiting_handoff` recovery document (never auto-recovered)."""
        claim_id = validate_firestore_id(str(claim_data.get("id") or claim_data.get("claim_id")), field_name="claim_id")
        if str(claim_data.get("status")) != ClaimStatus.APPROVED.value:
            raise InvalidOperationError("Recovery tracking can only be initialized for approved claims.")

        rec_id = self.recovery_doc_id(claim_id)
        db = self._manager.get_firestore()
        ref = db.collection(self.COLLECTION).document(rec_id)

        def _tx_init(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            if snap.exists:
                return snap.to_dict() or {}
            now_iso = datetime.now(timezone.utc).isoformat()
            record: dict[str, Any] = {
                "recovery_id": rec_id,
                "claim_id": claim_id,
                "found_report_id": str(claim_data.get("found_report_id") or ""),
                "lost_report_id": claim_data.get("lost_report_id"),
                "claimant_uid": claim_data.get("claimant_uid"),
                "finder_uid": claim_data.get("finder_uid"),
                "status": RecoveryStatus.AWAITING_HANDOFF.value,
                "handoff_location": claim_data.get("safe_location"),
                "scheduled_time_utc": None,
                "notes": None,
                "claimant_confirmed": False,
                "finder_confirmed": False,
                "admin_confirmed": False,
                "dispute_reason": None,
                "cancellation_reason": None,
                "timeline": [
                    {
                        "status": RecoveryStatus.AWAITING_HANDOFF.value,
                        "actor_role": actor_role,
                        "action": "initialized",
                        "timestamp_utc": now_iso,
                        "note": "Ownership claim approved; ready to schedule a safe public handoff.",
                    }
                ],
                "created_at_utc": now_iso,
                "updated_at_utc": now_iso,
            }
            if transaction is not None:
                transaction.set(ref, record)
            else:
                ref.set(record)
            return record

        return self._run_tx(_tx_init)

    def _get_or_bootstrap_recovery(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        ip_address: str,
    ) -> tuple[dict[str, Any], str]:
        clean_claim_id = validate_firestore_id(claim_id, field_name="claim_id")
        db = self._manager.get_firestore()
        rec_id = self.recovery_doc_id(clean_claim_id)
        rec_snap = db.collection(self.COLLECTION).document(rec_id).get()
        if rec_snap.exists:
            rec_data = rec_snap.to_dict() or {}
            actor_tag = self._assert_participant_or_admin(
                user=user,
                record=rec_data,
                target_id=clean_claim_id,
                ip_address=ip_address,
            )
            return rec_data, actor_tag

        claim_snap = db.collection(self.CLAIMS_COLLECTION).document(clean_claim_id).get()
        if not claim_snap.exists:
            raise NotFoundError("Claim not found for recovery tracking.")
        claim_data = claim_snap.to_dict() or {}
        actor_tag = self._assert_participant_or_admin(
            user=user,
            record=claim_data,
            target_id=clean_claim_id,
            ip_address=ip_address,
        )
        if str(claim_data.get("status")) != ClaimStatus.APPROVED.value:
            raise InvalidOperationError("Recovery tracking is only available after the ownership claim is approved.")
        created = self.initialize_for_approved_claim(claim_data=claim_data, actor_role=user.role.value)
        return created, actor_tag

    def get_recovery(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        ip_address: str,
    ) -> dict[str, Any]:
        rec_data, _ = self._get_or_bootstrap_recovery(user=user, claim_id=claim_id, ip_address=ip_address)
        return _to_recovery_response(rec_data).model_dump()

    def list_my_recoveries(self, *, user: AuthenticatedUser, limit: int = 25) -> list[dict[str, Any]]:
        db = self._manager.get_firestore()
        seen: dict[str, dict[str, Any]] = {}
        if user.role == UserRole.ADMIN:
            for d in db.collection(self.COLLECTION).limit(limit).stream():
                row = d.to_dict() or {}
                seen[str(row.get("recovery_id") or d.id)] = row
        else:
            for field in ("claimant_uid", "finder_uid"):
                for d in db.collection(self.COLLECTION).where(field, "==", user.uid).limit(limit).stream():
                    row = d.to_dict() or {}
                    seen[str(row.get("recovery_id") or d.id)] = row
        rows = sorted(seen.values(), key=lambda r: str(r.get("updated_at_utc") or ""), reverse=True)[:limit]
        return [_to_recovery_response(r).model_dump() for r in rows]

    def _notify_other_participant(
        self,
        *,
        record: dict[str, Any],
        actor: AuthenticatedUser,
        event_type: str,
        title: str,
        message: str,
        dedupe_suffix: str,
    ) -> None:
        from backend.services.claim_service import claim_service

        claim_id = str(record.get("claim_id"))
        targets = {str(u) for u in (record.get("claimant_uid"), record.get("finder_uid")) if u and str(u) != actor.uid}
        for recipient_uid in targets:
            claim_service.create_notification(
                recipient_uid=recipient_uid,
                event_type=event_type,
                title=title,
                message=message,
                target_id=claim_id,
                category="recovery",
                link_url=f"/verification.html?claim_id={claim_id}",
                idempotency_key=f"rec_{event_type}:{claim_id}:{dedupe_suffix}",
            )

    def schedule_handoff(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: RecoveryScheduleRequest,
        ip_address: str,
        background_tasks: BackgroundTasks | None = None,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        rec_data, actor_tag = self._get_or_bootstrap_recovery(user=user, claim_id=claim_id, ip_address=ip_address)
        rec_id = str(rec_data["recovery_id"])
        db = self._manager.get_firestore()
        ref = db.collection(self.COLLECTION).document(rec_id)
        scheduled_iso = payload.scheduled_time.astimezone(timezone.utc).isoformat()

        def _tx_schedule(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            data = snap.to_dict() or {}
            current = RecoveryStatus(str(data.get("status") or RecoveryStatus.AWAITING_HANDOFF.value))
            validate_recovery_transition(current, RecoveryStatus.HANDOFF_SCHEDULED)
            now_iso = datetime.now(timezone.utc).isoformat()
            timeline = list(data.get("timeline") or [])
            timeline.append(
                {
                    "status": RecoveryStatus.HANDOFF_SCHEDULED.value,
                    "actor_role": actor_tag,
                    "action": "handoff_scheduled",
                    "timestamp_utc": now_iso,
                    "note": f"{payload.handoff_location} @ {scheduled_iso}" + (f" — {payload.notes}" if payload.notes else ""),
                }
            )
            updates = {
                "status": RecoveryStatus.HANDOFF_SCHEDULED.value,
                "handoff_location": payload.handoff_location,
                "scheduled_time_utc": scheduled_iso,
                "notes": payload.notes,
                "claimant_confirmed": False,
                "finder_confirmed": False,
                "timeline": timeline,
                "updated_at_utc": now_iso,
            }
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_schedule)
        try:
            db.collection(self.CLAIMS_COLLECTION).document(str(updated["claim_id"])).update(
                {"safe_location": payload.handoff_location}
            )
        except Exception:
            pass
        self._notify_other_participant(
            record=updated,
            actor=user,
            event_type="recovery_handoff_scheduled",
            title="Handoff Window Scheduled",
            message=(
                f"Safe handoff scheduled at {payload.handoff_location} "
                f"for {scheduled_iso[:16].replace('T', ' ')} UTC."
            ),
            dedupe_suffix=str(updated.get("updated_at_utc")),
        )
        from backend.services.n8n_service import n8n_service

        n8n_service.schedule_background_event(
            background_tasks,
            event_type="recovery_handoff_reminder",
            entity_id=str(updated["claim_id"]),
            dedupe_tag=f"schedule:{updated.get('updated_at_utc')}",
            payload={
                "recovery_id": rec_id,
                "claim_id": updated["claim_id"],
                "recovery_status": updated["status"],
                "handoff_location": payload.handoff_location,
                "scheduled_time_utc": scheduled_iso,
            },
            settings=settings,
        )
        audit_logger.record(
            event_type="recovery_handoff_scheduled",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=str(updated["claim_id"]),
            outcome=RecoveryStatus.HANDOFF_SCHEDULED.value,
        )
        return _to_recovery_response(updated).model_dump()

    def confirm_handoff(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: RecoveryConfirmRequest,
        ip_address: str,
        background_tasks: BackgroundTasks | None = None,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        """
        Update handoff progress or record authorized recovery confirmation.
        Requires BOTH finder and claimant confirmations (or explicit Admin confirmation)
        before transitioning to `recovered` and marking the linked reports `recovered`.
        """
        rec_data, actor_tag = self._get_or_bootstrap_recovery(user=user, claim_id=claim_id, ip_address=ip_address)
        rec_id = str(rec_data["recovery_id"])
        db = self._manager.get_firestore()
        ref = db.collection(self.COLLECTION).document(rec_id)

        def _tx_confirm(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            data = snap.to_dict() or {}
            current = RecoveryStatus(str(data.get("status") or RecoveryStatus.AWAITING_HANDOFF.value))
            if current in TERMINAL_RECOVERY_STATUSES:
                raise ConflictError(f"Recovery is already finalized with status '{current.value}'.")
            if current == RecoveryStatus.DISPUTED:
                raise InvalidOperationError("Disputed recoveries require administrator resolution first.")

            claimant_conf = bool(data.get("claimant_confirmed", False))
            finder_conf = bool(data.get("finder_confirmed", False))
            admin_conf = bool(data.get("admin_confirmed", False))

            if payload.action == "start_handoff":
                target = RecoveryStatus.HANDOFF_IN_PROGRESS
                validate_recovery_transition(current, target)
            else:
                if actor_tag == "claimant":
                    claimant_conf = True
                elif actor_tag == "finder":
                    finder_conf = True
                else:
                    admin_conf = True

                both_confirmed = claimant_conf and finder_conf
                if admin_conf or both_confirmed:
                    target = RecoveryStatus.RECOVERED
                    if current in {RecoveryStatus.AWAITING_HANDOFF, RecoveryStatus.HANDOFF_SCHEDULED}:
                        validate_recovery_transition(current, RecoveryStatus.HANDOFF_IN_PROGRESS)
                        validate_recovery_transition(RecoveryStatus.HANDOFF_IN_PROGRESS, RecoveryStatus.RECOVERED)
                    else:
                        validate_recovery_transition(current, RecoveryStatus.RECOVERED)
                else:
                    target = RecoveryStatus.HANDOFF_IN_PROGRESS
                    validate_recovery_transition(current, target)

            now_iso = datetime.now(timezone.utc).isoformat()
            timeline = list(data.get("timeline") or [])
            timeline.append(
                {
                    "status": target.value,
                    "actor_role": actor_tag,
                    "action": payload.action,
                    "timestamp_utc": now_iso,
                    "note": payload.notes or (
                        "Both parties confirmed handoff completion."
                        if target == RecoveryStatus.RECOVERED
                        else f"{actor_tag.capitalize()} confirmation recorded; awaiting remaining party confirmation."
                    ),
                }
            )
            updates = {
                "status": target.value,
                "claimant_confirmed": claimant_conf,
                "finder_confirmed": finder_conf,
                "admin_confirmed": admin_conf,
                "timeline": timeline,
                "updated_at_utc": now_iso,
            }
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_confirm)
        if updated["status"] == RecoveryStatus.RECOVERED.value:
            self._mark_linked_reports_recovered(
                found_report_id=str(updated.get("found_report_id") or ""),
                lost_report_id=updated.get("lost_report_id"),
                actor_uid=user.uid,
            )

        self._notify_other_participant(
            record=updated,
            actor=user,
            event_type="recovery_updated",
            title=(
                "Item Marked Recovered"
                if updated["status"] == RecoveryStatus.RECOVERED.value
                else "Handoff Confirmation Recorded"
            ),
            message=(
                f"Recovery for claim {updated['claim_id']} is now '{updated['status']}'."
            ),
            dedupe_suffix=f"{updated['status']}:{updated.get('updated_at_utc')}",
        )
        from backend.services.n8n_service import n8n_service

        n8n_service.schedule_background_event(
            background_tasks,
            event_type="recovery_handoff_reminder",
            entity_id=str(updated["claim_id"]),
            dedupe_tag=f"confirm:{updated['status']}:{actor_tag}",
            payload={
                "recovery_id": rec_id,
                "claim_id": updated["claim_id"],
                "recovery_status": updated["status"],
                "handoff_location": updated.get("handoff_location"),
            },
            settings=settings,
        )
        audit_logger.record(
            event_type="recovery_confirmed" if updated["status"] == RecoveryStatus.RECOVERED.value else "recovery_handoff_step",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=str(updated["claim_id"]),
            outcome=str(updated["status"]),
            metadata={"action": payload.action, "actor_tag": actor_tag},
        )
        return _to_recovery_response(updated).model_dump()

    def _mark_linked_reports_recovered(
        self,
        *,
        found_report_id: str,
        lost_report_id: str | None,
        actor_uid: str,
    ) -> None:
        db = self._manager.get_firestore()
        now_iso = datetime.now(timezone.utc).isoformat()
        for col_key, rid in (("found_reports", found_report_id), ("lost_reports", lost_report_id)):
            if not rid:
                continue
            r_ref = db.collection(COLLECTIONS[col_key]).document(str(rid))
            snap = r_ref.get()
            if not snap.exists:
                continue
            r_data = snap.to_dict() or {}
            if str(r_data.get("status")) == ReportStatus.ACTIVE.value:
                history = list(r_data.get("status_history") or [])
                history.append(
                    {
                        "from_status": ReportStatus.ACTIVE.value,
                        "to_status": ReportStatus.RECOVERED.value,
                        "changed_by": actor_uid,
                        "changed_at": now_iso,
                        "reason": "Mutual/authorized recovery handoff confirmed",
                    }
                )
                r_ref.update(
                    {
                        "status": ReportStatus.RECOVERED.value,
                        "status_history": history,
                        "updated_at": now_iso,
                    }
                )

    def cancel_or_dispute(
        self,
        *,
        user: AuthenticatedUser,
        claim_id: str,
        payload: RecoveryCancelOrDisputeRequest,
        mode: str,
        ip_address: str,
        background_tasks: BackgroundTasks | None = None,
        settings: Settings | None = None,
    ) -> dict[str, Any]:
        rec_data, actor_tag = self._get_or_bootstrap_recovery(user=user, claim_id=claim_id, ip_address=ip_address)
        rec_id = str(rec_data["recovery_id"])
        db = self._manager.get_firestore()
        ref = db.collection(self.COLLECTION).document(rec_id)
        target = RecoveryStatus.HANDOFF_CANCELLED if mode == "cancel" else RecoveryStatus.DISPUTED

        def _tx_change(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            data = snap.to_dict() or {}
            current = RecoveryStatus(str(data.get("status") or RecoveryStatus.AWAITING_HANDOFF.value))
            validate_recovery_transition(current, target)
            now_iso = datetime.now(timezone.utc).isoformat()
            timeline = list(data.get("timeline") or [])
            timeline.append(
                {
                    "status": target.value,
                    "actor_role": actor_tag,
                    "action": mode,
                    "timestamp_utc": now_iso,
                    "note": payload.reason,
                }
            )
            updates: dict[str, Any] = {
                "status": target.value,
                "timeline": timeline,
                "updated_at_utc": now_iso,
            }
            if mode == "cancel":
                updates["cancellation_reason"] = payload.reason
            else:
                updates["dispute_reason"] = payload.reason
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_change)
        if mode == "dispute":
            alert = fraud_detection_service._persist_alert(
                alert_type="recovery_dispute",
                severity="high",
                target_uid=user.uid,
                ip_address=ip_address,
                summary=f"Recovery dispute opened for claim {updated['claim_id']}.",
                details={"recovery_id": rec_id, "claim_id": updated["claim_id"], "reason": payload.reason},
                dedupe_key=f"rec_dispute:{rec_id}:{updated.get('updated_at_utc')}",
            )
            from backend.services.n8n_service import n8n_service

            n8n_service.schedule_background_event(
                background_tasks,
                event_type="admin_security_alert",
                entity_id=str(alert.get("id") or rec_id),
                dedupe_tag=str(updated.get("updated_at_utc")),
                payload={
                    "alert_type": "recovery_dispute",
                    "severity": "high",
                    "claim_id": updated["claim_id"],
                },
                settings=settings,
            )

        self._notify_other_participant(
            record=updated,
            actor=user,
            event_type="recovery_updated",
            title="Handoff Cancelled" if mode == "cancel" else "Recovery Dispute Opened",
            message=f"Recovery status updated to '{target.value}': {payload.reason}",
            dedupe_suffix=f"{mode}:{updated.get('updated_at_utc')}",
        )
        audit_logger.record(
            event_type=f"recovery_{mode}",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=str(updated["claim_id"]),
            outcome=target.value,
        )
        return _to_recovery_response(updated).model_dump()

    def resolve_dispute(
        self,
        *,
        admin_user: AuthenticatedUser,
        claim_id: str,
        payload: RecoveryResolveDisputeRequest,
        ip_address: str,
    ) -> dict[str, Any]:
        if admin_user.role != UserRole.ADMIN:
            raise AuthorizationError("Only administrators can resolve recovery disputes.")
        rec_data, _ = self._get_or_bootstrap_recovery(user=admin_user, claim_id=claim_id, ip_address=ip_address)
        rec_id = str(rec_data["recovery_id"])
        db = self._manager.get_firestore()
        ref = db.collection(self.COLLECTION).document(rec_id)
        target = (
            RecoveryStatus.HANDOFF_SCHEDULED
            if payload.resolution == "resume_handoff"
            else RecoveryStatus.HANDOFF_CANCELLED
        )

        def _tx_resolve(transaction: Any) -> dict[str, Any]:
            snap = ref.get(transaction=transaction) if transaction is not None else ref.get()
            data = snap.to_dict() or {}
            current = RecoveryStatus(str(data.get("status") or RecoveryStatus.AWAITING_HANDOFF.value))
            if current != RecoveryStatus.DISPUTED:
                raise InvalidOperationError("Only disputed recovery workflows can be resolved here.")
            validate_recovery_transition(current, target)
            now_iso = datetime.now(timezone.utc).isoformat()
            timeline = list(data.get("timeline") or [])
            timeline.append(
                {
                    "status": target.value,
                    "actor_role": "admin",
                    "action": "dispute_resolved",
                    "timestamp_utc": now_iso,
                    "note": payload.reason,
                }
            )
            updates: dict[str, Any] = {
                "status": target.value,
                "timeline": timeline,
                "updated_at_utc": now_iso,
            }
            if payload.handoff_location:
                updates["handoff_location"] = payload.handoff_location
            if target == RecoveryStatus.HANDOFF_CANCELLED:
                updates["cancellation_reason"] = payload.reason
            if transaction is not None:
                transaction.update(ref, updates)
            else:
                ref.update(updates)
            data.update(updates)
            return data

        updated = self._run_tx(_tx_resolve)
        from backend.services.claim_service import claim_service

        for uid in {u for u in (updated.get("claimant_uid"), updated.get("finder_uid")) if u}:
            claim_service.create_notification(
                recipient_uid=str(uid),
                event_type="recovery_updated",
                title="Recovery Dispute Resolved",
                message=f"Administrator resolved dispute for claim {updated['claim_id']}: {target.value}.",
                target_id=str(updated["claim_id"]),
                category="recovery",
                link_url=f"/verification.html?claim_id={updated['claim_id']}",
                idempotency_key=f"rec_resolve:{updated['claim_id']}:{updated.get('updated_at_utc')}",
            )
        audit_logger.record(
            event_type="recovery_dispute_resolved",
            actor_uid=admin_user.uid,
            actor_role=admin_user.role.value,
            ip_address=ip_address,
            target_id=str(updated["claim_id"]),
            outcome=target.value,
        )
        return _to_recovery_response(updated).model_dump()


recovery_service = RecoveryService()
