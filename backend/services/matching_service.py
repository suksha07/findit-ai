"""Stage 5 AI Smart Matching service layer: bounded candidate lookup, Firestore persistence, and privacy-safe retrieval."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import logging
import threading
from typing import Any, Literal

from backend.ai_agents.image_matcher import ImageComparator
from backend.ai_agents.matching_engine import MatchingEngine
from backend.auth import AuthenticatedUser, UserRole
from backend.config import Settings, get_settings
from backend.database import COLLECTIONS, FirestoreDatabase, database
from backend.errors import AuthorizationError, InvalidOperationError, NotFoundError
from backend.models.items import (
    MatchRecordResponse,
    MatchRefreshRequest,
    MatchRefreshResponse,
    MatchReportSummary,
    MatchReviewRequest,
    PaginatedMatchesResponse,
    ReportCategory,
    ReportStatus,
    ReportVisibility,
)
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger

logger = logging.getLogger("findit.matching.service")
# Bound concurrent in-process background matching runs AND pending backlog size
# (limitation: FastAPI BackgroundTasks is an in-process best-effort runner,
# NOT a durable distributed job queue across restarts or workers).
_MATCHING_SEMAPHORE = asyncio.Semaphore(4)
_MAX_PENDING_MATCH_TASKS = 32
_pending_match_tasks = 0
_pending_match_lock = threading.Lock()


def _build_public_summary(doc: dict[str, Any], report_type: Literal["lost", "found"]) -> dict[str, Any]:
    """Project a report into a strict privacy-redacted match summary without private traits or UIDs."""
    from backend.services.report_service import _mask_contact_info, _mask_public_location

    return {
        "report_id": str(doc.get("report_id") or doc.get("id") or ""),
        "report_type": report_type,
        "item_name": str(doc.get("item_name") or doc.get("title") or ""),
        "category": str(doc.get("category") or ReportCategory.OTHER.value),
        "description": _mask_contact_info(str(doc.get("description") or "")),
        "location": str(doc.get("public_location") or _mask_public_location(str(doc.get("location") or ""))),
        "event_date": str(doc.get("event_date") or ""),
        "event_timezone": str(doc.get("event_timezone") or "UTC"),
        "status": str(doc.get("status") or ReportStatus.ACTIVE.value),
        "has_image": bool(doc.get("image_id")),
    }


def _to_match_response(data: dict[str, Any]) -> MatchRecordResponse:
    """Serialize persisted match document into public MatchRecordResponse (strips owner UIDs)."""
    lost_raw = dict(data.get("lost_summary") or {})
    found_raw = dict(data.get("found_summary") or {})
    return MatchRecordResponse(
        match_id=str(data.get("match_id") or data.get("id")),
        lost_report_id=str(data.get("lost_report_id")),
        found_report_id=str(data.get("found_report_id")),
        overall_score=float(data.get("overall_score", 0.0)),
        match_label=str(data.get("match_label", "Low similarity")),
        score_components=dict(data.get("score_components") or {}),
        positive_reasons=list(data.get("positive_reasons") or []),
        conflicting_info=list(data.get("conflicting_info") or []),
        score_disclaimer=str(
            data.get("score_disclaimer")
            or "Heuristic ranking score only — not a calibrated probability or automated ownership verification."
        ),
        algorithm_version=str(data.get("algorithm_version", "stage5-v1.0")),
        gemini_used=bool(data.get("gemini_used", False)),
        image_matching_used=bool(data.get("image_matching_used", False)),
        review_status=data.get("review_status", "pending"),
        lost_summary=MatchReportSummary(
            report_id=str(lost_raw.get("report_id") or data.get("lost_report_id")),
            report_type="lost",
            item_name=str(lost_raw.get("item_name") or ""),
            category=ReportCategory(str(lost_raw.get("category") or ReportCategory.OTHER.value)),
            description=str(lost_raw.get("description") or ""),
            location=str(lost_raw.get("location") or ""),
            event_date=str(lost_raw.get("event_date") or ""),
            event_timezone=str(lost_raw.get("event_timezone") or "UTC"),
            status=ReportStatus(str(lost_raw.get("status") or ReportStatus.ACTIVE.value)),
            has_image=bool(lost_raw.get("has_image", False)),
        ),
        found_summary=MatchReportSummary(
            report_id=str(found_raw.get("report_id") or data.get("found_report_id")),
            report_type="found",
            item_name=str(found_raw.get("item_name") or ""),
            category=ReportCategory(str(found_raw.get("category") or ReportCategory.OTHER.value)),
            description=str(found_raw.get("description") or ""),
            location=str(found_raw.get("location") or ""),
            event_date=str(found_raw.get("event_date") or ""),
            event_timezone=str(found_raw.get("event_timezone") or "UTC"),
            status=ReportStatus(str(found_raw.get("status") or ReportStatus.ACTIVE.value)),
            has_image=bool(found_raw.get("has_image", False)),
        ),
        created_at=datetime.fromisoformat(str(data["created_at"]).replace("Z", "+00:00")),
        updated_at=datetime.fromisoformat(str(data["updated_at"]).replace("Z", "+00:00")),
    )


class MatchingService:
    """Bounded AI smart matching, idempotent persistence, and RBAC-scoped match queries."""

    def __init__(self, db: FirestoreDatabase = database) -> None:
        self._db = db

    @staticmethod
    def build_match_id(lost_report_id: str, found_report_id: str) -> str:
        """Deterministic match document key preventing duplicate lost+found match pairs."""
        clean_lost = validate_firestore_id(lost_report_id, field_name="lost_report_id")
        clean_found = validate_firestore_id(found_report_id, field_name="found_report_id")
        return f"MTH-{clean_lost}__{clean_found}"

    @staticmethod
    def _collection_for(report_type: Literal["lost", "found"]) -> str:
        return COLLECTIONS["lost_reports"] if report_type == "lost" else COLLECTIONS["found_reports"]

    def _upsert_match_record(
        self,
        *,
        lost_doc: dict[str, Any],
        found_doc: dict[str, Any],
        evaluation: Any,
    ) -> dict[str, Any]:
        lost_id = str(lost_doc.get("report_id") or lost_doc.get("id"))
        found_id = str(found_doc.get("report_id") or found_doc.get("id"))
        match_id = self.build_match_id(lost_id, found_id)
        doc_ref = self._db.collection(COLLECTIONS["matches"]).document(match_id)

        def _tx_upsert(transaction: Any) -> dict[str, Any]:
            snap = doc_ref.get(transaction=transaction) if transaction is not None else doc_ref.get()
            existing = (snap.to_dict() or {}) if snap.exists else {}
            now_iso = datetime.now(timezone.utc).isoformat()
            preserved_review = existing.get("review_status", "pending")
            if preserved_review not in {"pending", "relevant", "dismissed"}:
                preserved_review = "pending"

            lost_uid = lost_doc.get("owner_uid")
            found_uid = found_doc.get("owner_uid")
            participant_uids = sorted({str(u) for u in (lost_uid, found_uid) if u})
            record: dict[str, Any] = {
                "match_id": match_id,
                "lost_report_id": lost_id,
                "found_report_id": found_id,
                "lost_owner_uid": lost_uid,
                "found_owner_uid": found_uid,
                "participant_uids": participant_uids,
                "lost_summary": _build_public_summary(lost_doc, "lost"),
                "found_summary": _build_public_summary(found_doc, "found"),
                "overall_score": evaluation.overall_score,
                "match_label": evaluation.match_label,
                "score_components": evaluation.score_components,
                "positive_reasons": evaluation.positive_reasons,
                "conflicting_info": evaluation.conflicting_info,
                "score_disclaimer": evaluation.score_disclaimer,
                "algorithm_version": evaluation.algorithm_version,
                "gemini_used": evaluation.gemini_used,
                "image_matching_used": evaluation.image_matching_used,
                "review_status": preserved_review,
                "created_at": existing.get("created_at", now_iso),
                "updated_at": now_iso,
            }
            if transaction is not None:
                transaction.set(doc_ref, record)
            else:
                doc_ref.set(record)
            return record

        persisted = self._db.run_transaction(_tx_upsert)
        from backend.services.claim_service import claim_service

        for uid in (lost_doc.get("owner_uid"), found_doc.get("owner_uid")):
            if uid:
                claim_service.create_notification(
                    recipient_uid=str(uid),
                    event_type="potential_match_found",
                    title=f"{evaluation.match_label} Found",
                    message=(
                        f"AI Smart Matching linked {lost_doc.get('item_name', 'Lost item')} "
                        f"with {found_doc.get('item_name', 'Found item')} ({evaluation.match_label})."
                    ),
                    target_id=str(persisted["match_id"]),
                    category="match",
                    link_url=f"/matches.html?match_id={persisted['match_id']}",
                    idempotency_key=f"match_notif:{persisted['match_id']}",
                )
        return persisted

    async def generate_matches_for_report(
        self,
        *,
        report_type: Literal["lost", "found"],
        report_data: dict[str, Any],
        settings: Settings | None = None,
        image_comparator: ImageComparator | None = None,
        allow_gemini: bool = True,
    ) -> list[dict[str, Any]]:
        """
        Evaluate a newly created or refreshed public active report against bounded active
        candidates of the opposite type, persisting matches >= configured threshold.
        Never scans the entire database and never includes private or closed reports.
        """
        cfg = settings or get_settings()
        visibility = str(report_data.get("visibility", ""))
        status = str(report_data.get("status", ""))
        if visibility != ReportVisibility.PUBLIC_SUMMARY.value or status != ReportStatus.ACTIVE.value:
            return []

        opposite_type: Literal["lost", "found"] = "found" if report_type == "lost" else "lost"
        candidates, _ = self._db.query_documents(
            self._collection_for(opposite_type),
            filters=[
                ("visibility", "==", ReportVisibility.PUBLIC_SUMMARY.value),
                ("status", "==", ReportStatus.ACTIVE.value),
            ],
            order_by_field="created_at",
            descending=True,
            limit=cfg.matching_candidate_limit,
        )

        engine = MatchingEngine(
            settings=cfg,
            firebase_mgr=self._db._manager,
            image_comparator=image_comparator,
        )

        persisted: list[dict[str, Any]] = []
        for candidate in candidates:
            if (
                str(candidate.get("visibility", "")) != ReportVisibility.PUBLIC_SUMMARY.value
                or str(candidate.get("status", "")) != ReportStatus.ACTIVE.value
            ):
                continue

            lost_doc = report_data if report_type == "lost" else candidate
            found_doc = candidate if report_type == "lost" else report_data

            evaluation = await engine.evaluate_pair(
                lost_doc,
                found_doc,
                allow_gemini=allow_gemini,
            )
            if evaluation.overall_score >= cfg.matching_min_score:
                record = self._upsert_match_record(
                    lost_doc=lost_doc,
                    found_doc=found_doc,
                    evaluation=evaluation,
                )
                persisted.append(record)
                from backend.services.n8n_service import n8n_service

                await n8n_service.dispatch_event_background(
                    event_type="potential_match_found",
                    entity_id=str(record["match_id"]),
                    dedupe_tag=str(record.get("algorithm_version", "stage5")),
                    payload={
                        "match_id": record["match_id"],
                        "lost_report_id": record["lost_report_id"],
                        "found_report_id": record["found_report_id"],
                        "overall_score": record["overall_score"],
                        "match_label": record["match_label"],
                    },
                    settings=cfg,
                )

        persisted.sort(key=lambda item: float(item.get("overall_score", 0.0)), reverse=True)
        return persisted

    def reset_background_slots(self) -> None:
        """Reset pending background matching slot counter on application shutdown."""
        global _pending_match_tasks
        with _pending_match_lock:
            _pending_match_tasks = 0

    def schedule_background_match(
        self,
        background_tasks: Any,
        *,
        report_type: Literal["lost", "found"],
        report_data: dict[str, Any],
        settings: Settings | None = None,
    ) -> bool:
        """
        Queue a bounded non-blocking background match task if pending backlog capacity allows.
        Returns True if scheduled, False if dropped due to backlog cap (never blocks report creation).
        """
        global _pending_match_tasks
        if background_tasks is None:
            return False
        with _pending_match_lock:
            if _pending_match_tasks >= _MAX_PENDING_MATCH_TASKS:
                logger.warning(
                    "Background matching backlog full (%d pending); skipping auto-match for %s report %s.",
                    _pending_match_tasks,
                    report_type,
                    report_data.get("report_id", "-"),
                )
                return False
            _pending_match_tasks += 1

        background_tasks.add_task(
            self.generate_matches_for_report_background,
            report_type=report_type,
            report_data=report_data,
            settings=settings,
            _reserved_slot=True,
        )
        return True

    async def generate_matches_for_report_background(
        self,
        *,
        report_type: Literal["lost", "found"],
        report_data: dict[str, Any],
        settings: Settings | None = None,
        _reserved_slot: bool = False,
    ) -> list[dict[str, Any]]:
        """
        Bounded non-blocking background matching entry point for FastAPI BackgroundTasks.
        Limitation: executes in-process after HTTP 201 is returned; not a durable external queue.
        """
        global _pending_match_tasks
        cfg = settings or get_settings()
        try:
            async with _MATCHING_SEMAPHORE:
                return await asyncio.wait_for(
                    self.generate_matches_for_report(
                        report_type=report_type,
                        report_data=report_data,
                        settings=cfg,
                    ),
                    timeout=cfg.matching_gemini_timeout_seconds + 5.0,
                )
        except Exception as exc:
            logger.warning(
                "Background matching failed safely for %s report %s: %s",
                report_type,
                report_data.get("report_id", "-"),
                type(exc).__name__,
            )
            return []
        finally:
            if _reserved_slot:
                with _pending_match_lock:
                    _pending_match_tasks = max(0, _pending_match_tasks - 1)

    def remove_matches_for_report(self, *, report_type: Literal["lost", "found"], report_id: str) -> int:
        """Delete stale match records when a report becomes private, recovered, closed, or deleted."""
        field = "lost_report_id" if report_type == "lost" else "found_report_id"
        try:
            matches, _ = self._db.query_documents(
                COLLECTIONS["matches"],
                filters=[(field, "==", report_id)],
                limit=50,
            )
            removed = 0
            for m in matches:
                mid = str(m.get("match_id") or m.get("id") or "")
                if mid:
                    self._db.delete_document(COLLECTIONS["matches"], mid)
                    removed += 1
            return removed
        except Exception as exc:
            logger.warning("Failed pruning stale matches for %s %s: %s", report_type, report_id, type(exc).__name__)
            return 0

    def list_authorized_matches(
        self,
        *,
        user: AuthenticatedUser,
        report_id: str | None = None,
        review_status: Literal["pending", "relevant", "dismissed"] | None = None,
        min_score: float | None = None,
        limit: int = 20,
        cursor: str | None = None,
        settings: Settings | None = None,
    ) -> PaginatedMatchesResponse:
        """
        Return bounded, cursor-paginated matches authorized solely for the caller
        (`participant_uids array_contains user.uid` or admin), deduplicated across lost/found
        ownership and deterministically ordered across shared timestamps/scores.
        """
        cfg = settings or get_settings()
        clean_report_id = validate_firestore_id(report_id, field_name="report_id") if report_id else None
        clean_cursor = validate_firestore_id(cursor, field_name="cursor") if cursor else None

        base_filters: list[tuple[str, str, Any]] = []
        if user.role != UserRole.ADMIN:
            base_filters.append(("participant_uids", "array_contains", user.uid))
        if review_status:
            base_filters.append(("review_status", "==", review_status))

        if clean_cursor:
            cursor_doc = self._db.get_document(COLLECTIONS["matches"], clean_cursor)
            if cursor_doc is None:
                raise InvalidOperationError(f"Invalid pagination cursor '{clean_cursor}'.")
            if user.role != UserRole.ADMIN and user.uid not in {
                cursor_doc.get("lost_owner_uid"),
                cursor_doc.get("found_owner_uid"),
            }:
                raise InvalidOperationError(f"Invalid pagination cursor '{clean_cursor}'.")

        needs_post_filter = bool(clean_report_id or min_score is not None)
        collected: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        batch_cursor = clean_cursor
        next_cursor: str | None = None
        max_batches = 3 if needs_post_filter else 1

        for _ in range(max_batches):
            batch_docs, batch_next = self._db.query_documents(
                COLLECTIONS["matches"],
                filters=base_filters or None,
                order_by_field="updated_at",
                descending=True,
                limit=limit,
                cursor_id=batch_cursor,
            )
            filtered_batch: list[dict[str, Any]] = []
            for item in batch_docs:
                mid = str(item.get("match_id") or item.get("id"))
                if mid in seen_ids:
                    continue
                if clean_report_id and clean_report_id not in {
                    item.get("lost_report_id"),
                    item.get("found_report_id"),
                }:
                    continue
                if min_score is not None and float(item.get("overall_score", 0.0)) < min_score:
                    continue
                seen_ids.add(mid)
                filtered_batch.append(item)

            collected.extend(filtered_batch)
            if len(collected) >= limit:
                overflow = len(collected) > limit
                collected = collected[:limit]
                last_id = str(collected[-1].get("match_id") or collected[-1].get("id"))
                has_remaining_in_batch = bool(batch_docs) and (
                    str(batch_docs[-1].get("match_id") or batch_docs[-1].get("id")) != last_id
                )
                next_cursor = last_id if (overflow or has_remaining_in_batch or batch_next) else None
                break
            if not batch_next:
                next_cursor = None
                break
            batch_cursor = batch_next
            next_cursor = batch_next

        integ = cfg.get_integration_status()
        responses = [_to_match_response(m) for m in collected]
        return PaginatedMatchesResponse(
            items=responses,
            next_cursor=next_cursor,
            count=len(responses),
            algorithm_version=cfg.matching_algorithm_version,
            gemini_configured=integ["gemini_configured"],
            image_matching_configured=integ["gemini_configured"] or bool(cfg.google_application_credentials.strip()),
        )

    def get_match_by_id(self, *, user: AuthenticatedUser, match_id: str) -> MatchRecordResponse:
        """Retrieve a single match record after verifying caller authorization."""
        clean_id = validate_firestore_id(match_id, field_name="match_id")
        doc = self._db.get_document(COLLECTIONS["matches"], clean_id)
        if doc is None:
            raise NotFoundError(f"Match '{clean_id}' not found.")

        is_participant = user.uid in {doc.get("lost_owner_uid"), doc.get("found_owner_uid")}
        if user.role != UserRole.ADMIN and not is_participant:
            raise AuthorizationError("You do not have permission to view this match.")

        return _to_match_response(doc)

    async def refresh_matches(
        self,
        *,
        user: AuthenticatedUser,
        payload: MatchRefreshRequest,
        ip_address: str,
        settings: Settings | None = None,
    ) -> MatchRefreshResponse:
        """
        Re-run bounded AI matching for a specific authorized report or for the caller's
        recent active public reports (up to 5 reports).
        """
        cfg = settings or get_settings()
        targets: list[tuple[Literal["lost", "found"], dict[str, Any]]] = []

        if payload.report_id:
            r_type: Literal["lost", "found"] = payload.report_type or (
                "lost" if payload.report_id.startswith("LOST-") else "found"
            )
            doc = self._db.get_document(self._collection_for(r_type), payload.report_id)
            if doc is None:
                raise NotFoundError(f"Report '{payload.report_id}' not found.")
            if user.role != UserRole.ADMIN and doc.get("owner_uid") != user.uid:
                raise AuthorizationError("Only the report owner or an admin can refresh matches for this report.")
            targets.append((r_type, doc))
        else:
            for r_type in ("lost", "found"):
                docs, _ = self._db.query_documents(
                    self._collection_for(r_type),
                    filters=[
                        ("owner_uid", "==", user.uid),
                        ("visibility", "==", ReportVisibility.PUBLIC_SUMMARY.value),
                        ("status", "==", ReportStatus.ACTIVE.value),
                    ],
                    order_by_field="created_at",
                    descending=True,
                    limit=3,
                )
                for d in docs:
                    targets.append((r_type, d))
            targets = targets[:5]

        total_persisted = 0
        for r_type, doc in targets:
            results = await self.generate_matches_for_report(
                report_type=r_type,
                report_data=doc,
                settings=cfg,
            )
            total_persisted += len(results)

        audit_logger.record(
            event_type="matches_refreshed",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=payload.report_id,
            outcome="success",
            metadata={"refreshed_reports": len(targets), "matches_persisted": total_persisted},
        )
        from backend.services.fraud_detection_service import fraud_detection_service

        fraud_detection_service.record_verification_or_refresh(
            uid=user.uid,
            target_id=payload.report_id or "all",
            ip_address=ip_address,
            settings=cfg,
        )

        integ = cfg.get_integration_status()
        return MatchRefreshResponse(
            refreshed_reports=len(targets),
            matches_evaluated=len(targets) * cfg.matching_candidate_limit,
            matches_persisted=total_persisted,
            algorithm_version=cfg.matching_algorithm_version,
            gemini_configured=integ["gemini_configured"],
            image_matching_configured=integ["gemini_configured"] or bool(cfg.google_application_credentials.strip()),
        )

    def review_match(
        self,
        *,
        user: AuthenticatedUser,
        match_id: str,
        payload: MatchReviewRequest,
        ip_address: str,
    ) -> MatchRecordResponse:
        """
        Allow authorized participants or admins to mark a match suggestion relevant or dismissed.
        Never marks reports recovered or approves ownership claims automatically.
        """
        clean_id = validate_firestore_id(match_id, field_name="match_id")
        doc = self._db.get_document(COLLECTIONS["matches"], clean_id)
        if doc is None:
            raise NotFoundError(f"Match '{clean_id}' not found.")

        is_participant = user.uid in {doc.get("lost_owner_uid"), doc.get("found_owner_uid")}
        if user.role != UserRole.ADMIN and not is_participant:
            raise AuthorizationError("Only match participants or admins can review this suggestion.")

        now_iso = datetime.now(timezone.utc).isoformat()
        updates = {
            "review_status": payload.review_status,
            "reviewed_by": user.uid,
            "review_reason": payload.reason,
            "updated_at": now_iso,
        }
        self._db.update_document(COLLECTIONS["matches"], clean_id, updates)
        doc.update(updates)

        audit_logger.record(
            event_type="match_reviewed",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome=payload.review_status,
            metadata={"lost_report_id": doc.get("lost_report_id"), "found_report_id": doc.get("found_report_id")},
        )
        return _to_match_response(doc)


matching_service = MatchingService()
