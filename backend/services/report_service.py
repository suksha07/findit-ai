"""Reusable Cloud Firestore service layer for lost and found item reports."""

from datetime import datetime, time as dt_time, timezone
import re
from typing import Any, Literal
import uuid

from fastapi import BackgroundTasks

from backend.auth import AuthenticatedUser, UserRole
from backend.database import COLLECTIONS, FirestoreDatabase, database
from backend.errors import AuthorizationError, NotFoundError
from backend.models.reports import (
    FoundReportCreate,
    FoundReportUpdate,
    LostReportCreate,
    LostReportUpdate,
    PaginatedReportsResponse,
    ReportCategory,
    ReportResponse,
    ReportSearchFilters,
    ReportStatus,
    ReportStatusUpdate,
    ReportVisibility,
    StatusHistoryEntry,
    to_utc_event_timestamp,
    validate_status_transition,
)
from backend.security import validate_firestore_id
from backend.services.audit_service import audit_logger
from backend.services.fraud_service import fraud_service
from backend.services.storage_service import storage_service

EMAIL_MASK_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_MASK_PATTERN = re.compile(r"(?:\+?\d[\d\s().-]{7,}\d)")
SENSITIVE_LOCATION_QUALIFIER = re.compile(
    r"\b(?:room|rm|desk|seat|apt|apartment|flat|suite|floor|flr|locker|cabin|house|street|st|road|rd|lane|ln)\b.*$",
    re.IGNORECASE,
)
STREET_NUMBER_PATTERN = re.compile(r"^\d{1,5}[A-Za-z]?\s+")
TOKEN_PATTERN = re.compile(r"[a-z0-9]{2,}")


def _mask_contact_info(text: str) -> str:
    """Redact accidental email addresses or phone numbers in public output."""
    masked = EMAIL_MASK_PATTERN.sub("[contact hidden]", text)
    return PHONE_MASK_PATTERN.sub("[contact hidden]", masked)


def _mask_public_location(location: str) -> str:
    """Generalize exact room, desk, floor, or personal street address details in public responses."""
    cleaned = _mask_contact_info(location).strip()
    if STREET_NUMBER_PATTERN.match(cleaned):
        cleaned = STREET_NUMBER_PATTERN.sub("", cleaned).strip()

    for sep in ("—", " - ", ","):
        if sep in cleaned:
            prefix = cleaned.split(sep, 1)[0].strip()
            if len(prefix) >= 2:
                cleaned = prefix
                break

    cleaned = SENSITIVE_LOCATION_QUALIFIER.sub("", cleaned).strip(" ,.-—")
    if not cleaned:
        return "Approximate area protected"
    if cleaned != location.strip():
        return f"{cleaned} (approximate area)"
    return cleaned


def _extract_search_tokens(item_name: str, category: str, public_location: str) -> list[str]:
    """Build bounded public search tokens (never includes private_traits or private_details)."""
    raw = f"{item_name} {category} {public_location}".lower()
    seen: list[str] = []
    for tok in TOKEN_PATTERN.findall(raw):
        if tok not in seen:
            seen.append(tok)
        if len(seen) >= 20:
            break
    return seen


def _parse_iso_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _to_report_response(
    data: dict[str, Any],
    *,
    report_type: Literal["lost", "found"],
    viewer: AuthenticatedUser | None = None,
    include_approx_coords: bool = False,
) -> ReportResponse:
    """Project raw Firestore report document into a privacy-enforced ReportResponse."""
    from backend.config import get_settings

    is_owner = bool(viewer and data.get("owner_uid") == viewer.uid)
    is_admin = bool(viewer and viewer.role == UserRole.ADMIN)
    privileged = is_owner or is_admin
    cfg = get_settings()
    has_consent = bool(data.get("location_consent", False))
    raw_lat = data.get("latitude")
    raw_lng = data.get("longitude")
    has_coords = (
        has_consent
        and isinstance(raw_lat, (int, float))
        and isinstance(raw_lng, (int, float))
    )
    approx_lat: float | None = None
    approx_lng: float | None = None
    if has_coords and (privileged or (include_approx_coords and viewer is not None)):
        precision = cfg.maps_approximate_precision_decimals
        approx_lat = round(float(raw_lat), precision)
        approx_lng = round(float(raw_lng), precision)

    raw_status = str(data.get("status", ReportStatus.ACTIVE.value))
    if raw_status == "open":
        raw_status = ReportStatus.ACTIVE.value

    raw_visibility = str(data.get("visibility", ReportVisibility.PUBLIC_SUMMARY.value))
    description = str(data.get("description", ""))
    location = str(data.get("location", ""))

    history_raw = data.get("status_history") or []
    history = (
        [
            StatusHistoryEntry(
                from_status=str(item.get("from_status", "")),
                to_status=str(item.get("to_status", "")),
                changed_by=str(item.get("changed_by", "")),
                changed_at=_parse_iso_dt(item.get("changed_at")),
                reason=item.get("reason"),
            )
            for item in history_raw
        ]
        if privileged
        else None
    )

    event_ts_raw = data.get("event_timestamp_utc")
    event_ts = _parse_iso_dt(event_ts_raw) if event_ts_raw else None

    return ReportResponse(
        report_id=str(data.get("report_id") or data.get("id")),
        report_type=report_type,
        item_name=str(data.get("item_name") or data.get("title") or ""),
        category=ReportCategory(str(data.get("category", ReportCategory.OTHER.value))),
        description=description if privileged else _mask_contact_info(description),
        location=location if privileged else _mask_public_location(location),
        event_date=str(data.get("event_date", "")),
        event_time=str(data.get("event_time", "")),
        event_timezone=str(data.get("event_timezone", "UTC")),
        event_timestamp_utc=event_ts,
        status=ReportStatus(raw_status),
        visibility=ReportVisibility(raw_visibility),
        created_at=_parse_iso_dt(data.get("created_at") or data.get("created_at_utc")),
        updated_at=_parse_iso_dt(data.get("updated_at") or data.get("updated_at_utc") or data.get("created_at")),
        has_image=bool(data.get("image_id")),
        has_coordinates=has_coords,
        location_consent=has_consent if privileged else False,
        approximate_latitude=approx_lat,
        approximate_longitude=approx_lng,
        latitude=float(raw_lat) if (privileged and has_coords) else None,
        longitude=float(raw_lng) if (privileged and has_coords) else None,
        map_place_label=data.get("map_place_label") if privileged else None,
        owner_uid=data.get("owner_uid") if privileged else None,
        image_id=data.get("image_id") if privileged else None,
        private_traits=data.get("private_traits") if (privileged and report_type == "lost") else None,
        private_details=data.get("private_details") if (privileged and report_type == "found") else None,
        status_history=history,
    )


class ReportService:
    """CRUD, bounded search, pagination, transactional status transitions, and privacy service."""

    def __init__(self, db: FirestoreDatabase = database) -> None:
        self._db = db

    @staticmethod
    def _collection_for(report_type: Literal["lost", "found"]) -> str:
        return COLLECTIONS["lost_reports"] if report_type == "lost" else COLLECTIONS["found_reports"]

    def _create_report_common(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        payload: LostReportCreate | FoundReportCreate,
        ip_address: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> ReportResponse:
        if payload.image_id:
            storage_service.assert_user_owns_image(
                user=user,
                image_id=payload.image_id,
                ip_address=ip_address,
            )

        report_id = f"{report_type.upper()}-{uuid.uuid4().hex[:12]}"
        now_utc = datetime.now(timezone.utc)
        event_utc = to_utc_event_timestamp(payload.event_date, payload.event_time, payload.event_timezone)
        public_loc = _mask_public_location(payload.location)

        record: dict[str, Any] = {
            "report_id": report_id,
            "owner_uid": user.uid,
            "item_name": payload.item_name,
            "category": payload.category.value,
            "description": payload.description,
            "image_id": payload.image_id,
            "location": payload.location,
            "public_location": public_loc,
            "location_consent": bool(payload.location_consent),
            "latitude": float(payload.latitude) if (payload.location_consent and payload.latitude is not None) else None,
            "longitude": float(payload.longitude) if (payload.location_consent and payload.longitude is not None) else None,
            "map_place_label": payload.map_place_label if payload.location_consent else None,
            "event_date": event_utc.date().isoformat(),
            "event_time": event_utc.time().replace(tzinfo=None).isoformat(timespec="seconds"),
            "event_timezone": payload.event_timezone,
            "event_timestamp_utc": event_utc.isoformat(),
            "status": ReportStatus.ACTIVE.value,
            "visibility": payload.visibility.value,
            "search_tokens": _extract_search_tokens(payload.item_name, payload.category.value, public_loc),
            "status_history": [],
            "created_at": now_utc.isoformat(),
            "updated_at": now_utc.isoformat(),
        }
        if isinstance(payload, LostReportCreate):
            record["private_traits"] = payload.private_traits
        else:
            record["private_details"] = payload.private_details

        collection_name = self._collection_for(report_type)
        try:
            self._db.set_document(collection_name, report_id, record)
            if payload.image_id:
                storage_service.bind_image_to_report(
                    image_id=payload.image_id,
                    report_id=report_id,
                    report_type=report_type,
                    visibility=payload.visibility,
                )
        except Exception:
            if payload.image_id:
                storage_service.delete_orphan_image(
                    user=user,
                    image_id=payload.image_id,
                    ip_address=ip_address,
                    reason="report_creation_failed",
                )
            raise

        fraud_service.check_duplicate_report(
            uid=user.uid,
            title=payload.item_name,
            location=payload.location,
            category=payload.category.value,
            ip_address=ip_address,
        )
        from backend.services.fraud_detection_service import fraud_detection_service

        fraud_detection_service.record_report_creation(
            uid=user.uid,
            report_id=report_id,
            ip_address=ip_address,
        )
        audit_logger.record(
            event_type="report_created",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=report_id,
            outcome="success",
            metadata={"report_type": report_type, "category": payload.category.value},
        )
        if (
            background_tasks is not None
            and record.get("visibility") == ReportVisibility.PUBLIC_SUMMARY.value
            and record.get("status") == ReportStatus.ACTIVE.value
        ):
            from backend.services.matching_service import matching_service

            matching_service.schedule_background_match(
                background_tasks,
                report_type=report_type,
                report_data=dict(record),
            )
        if background_tasks is not None:
            from backend.services.n8n_service import n8n_service

            n8n_event = "lost_report_created" if report_type == "lost" else "found_report_created"
            n8n_service.schedule_background_event(
                background_tasks,
                event_type=n8n_event,
                entity_id=report_id,
                dedupe_tag="created",
                payload={
                    "report_id": report_id,
                    "report_type": report_type,
                    "category": payload.category.value,
                    "item_name": payload.item_name,
                    "public_location": public_loc,
                    "visibility": payload.visibility.value,
                },
            )
        return _to_report_response(record, report_type=report_type, viewer=user)

    def create_lost_report(
        self,
        *,
        user: AuthenticatedUser,
        payload: LostReportCreate,
        ip_address: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> ReportResponse:
        return self._create_report_common(
            user=user,
            report_type="lost",
            payload=payload,
            ip_address=ip_address,
            background_tasks=background_tasks,
        )

    def create_found_report(
        self,
        *,
        user: AuthenticatedUser,
        payload: FoundReportCreate,
        ip_address: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> ReportResponse:
        return self._create_report_common(
            user=user,
            report_type="found",
            payload=payload,
            ip_address=ip_address,
            background_tasks=background_tasks,
        )

    def get_report_by_id(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        report_id: str,
    ) -> ReportResponse:
        """Fetch a single report with private-visibility and redaction enforcement."""
        clean_id = validate_firestore_id(report_id, field_name="report_id")
        doc = self._db.get_document(self._collection_for(report_type), clean_id)
        if doc is None:
            raise NotFoundError(f"{report_type.capitalize()} report '{clean_id}' not found.")

        is_owner = doc.get("owner_uid") == user.uid
        is_admin = user.role == UserRole.ADMIN
        if doc.get("visibility") == ReportVisibility.PRIVATE.value and not (is_owner or is_admin):
            raise AuthorizationError("You do not have permission to view this private report.")

        return _to_report_response(doc, report_type=report_type, viewer=user, include_approx_coords=True)

    def get_report_image_url(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        report_id: str,
        ip_address: str,
    ) -> dict[str, Any]:
        """Deliver short-lived signed URL for a report photograph with public/private authorization."""
        clean_id = validate_firestore_id(report_id, field_name="report_id")
        doc = self._db.get_document(self._collection_for(report_type), clean_id)
        if doc is None:
            raise NotFoundError(f"{report_type.capitalize()} report '{clean_id}' not found.")
        return storage_service.get_report_image_access(
            user=user,
            report_data=doc,
            ip_address=ip_address,
        )

    def get_user_reports(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        limit: int = 20,
        cursor: str | None = None,
    ) -> PaginatedReportsResponse:
        """Fetch paginated reports belonging solely to the authenticated user."""
        clean_cursor = validate_firestore_id(cursor, field_name="cursor") if cursor else None
        docs, next_cursor = self._db.query_documents(
            self._collection_for(report_type),
            filters=[("owner_uid", "==", user.uid)],
            order_by_field="created_at",
            descending=True,
            limit=limit,
            cursor_id=clean_cursor,
        )
        items = [_to_report_response(d, report_type=report_type, viewer=user) for d in docs]
        return PaginatedReportsResponse(items=items, next_cursor=next_cursor, count=len(items))

    def update_report(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        report_id: str,
        payload: LostReportUpdate | FoundReportUpdate,
        ip_address: str,
    ) -> ReportResponse:
        """Update a report after verifying ownership or admin privileges and valid status transitions."""
        clean_id = validate_firestore_id(report_id, field_name="report_id")
        collection = self._collection_for(report_type)
        doc = self._db.get_document(collection, clean_id)
        if doc is None:
            raise NotFoundError(f"{report_type.capitalize()} report '{clean_id}' not found.")

        if user.role != UserRole.ADMIN and doc.get("owner_uid") != user.uid:
            raise AuthorizationError("Only the report owner or an admin can update this report.")

        raw_updates = payload.model_dump(exclude_none=True)
        now_utc = datetime.now(timezone.utc)

        if "status" in raw_updates:
            current_status = ReportStatus(str(doc.get("status", ReportStatus.ACTIVE.value)))
            new_status = ReportStatus(raw_updates["status"])
            validate_status_transition(current_status, new_status)
            raw_updates["status"] = new_status.value
            if current_status != new_status:
                history = list(doc.get("status_history") or [])
                history.append(
                    {
                        "from_status": current_status.value,
                        "to_status": new_status.value,
                        "changed_by": user.uid,
                        "changed_at": now_utc.isoformat(),
                        "reason": "Report update",
                    }
                )
                raw_updates["status_history"] = history

        if "category" in raw_updates:
            raw_updates["category"] = ReportCategory(raw_updates["category"]).value
        if "visibility" in raw_updates:
            raw_updates["visibility"] = ReportVisibility(raw_updates["visibility"]).value
            if doc.get("image_id"):
                try:
                    self._db.update_document(
                        storage_service.COLLECTION,
                        str(doc["image_id"]),
                        {"report_visibility": raw_updates["visibility"]},
                    )
                except Exception:
                    pass
        if "event_date" in raw_updates or "event_time" in raw_updates or "event_timezone" in raw_updates:
            eff_date = raw_updates.get("event_date") or datetime.fromisoformat(str(doc.get("event_date"))).date()
            eff_time = raw_updates.get("event_time") or dt_time.fromisoformat(str(doc.get("event_time")))
            eff_tz = raw_updates.get("event_timezone") or str(doc.get("event_timezone", "UTC"))
            utc_ts = to_utc_event_timestamp(eff_date, eff_time, eff_tz)
            raw_updates["event_date"] = utc_ts.date().isoformat()
            raw_updates["event_time"] = utc_ts.time().replace(tzinfo=None).isoformat(timespec="seconds")
            raw_updates["event_timezone"] = eff_tz
            raw_updates["event_timestamp_utc"] = utc_ts.isoformat()

        if "location" in raw_updates:
            raw_updates["public_location"] = _mask_public_location(raw_updates["location"])

        if raw_updates.get("location_consent") is False:
            raw_updates["latitude"] = None
            raw_updates["longitude"] = None
            raw_updates["map_place_label"] = None
        elif "latitude" in raw_updates or "longitude" in raw_updates:
            effective_consent = (
                raw_updates["location_consent"]
                if "location_consent" in raw_updates
                else bool(doc.get("location_consent", False))
            )
            if not effective_consent:
                raise AuthorizationError("Cannot save coordinates without user location_consent.")

        if any(k in raw_updates for k in ("item_name", "category", "location")):
            raw_updates["search_tokens"] = _extract_search_tokens(
                raw_updates.get("item_name", doc.get("item_name", "")),
                raw_updates.get("category", doc.get("category", "")),
                raw_updates.get("public_location", doc.get("public_location", "")),
            )

        if raw_updates:
            raw_updates["updated_at"] = now_utc.isoformat()
            self._db.update_document(collection, clean_id, raw_updates)
            doc.update(raw_updates)
            if (
                doc.get("visibility") != ReportVisibility.PUBLIC_SUMMARY.value
                or doc.get("status") != ReportStatus.ACTIVE.value
            ):
                from backend.services.matching_service import matching_service

                matching_service.remove_matches_for_report(report_type=report_type, report_id=clean_id)

        audit_logger.record(
            event_type="report_updated",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="success",
            metadata={"report_type": report_type, "updated_fields": sorted(raw_updates.keys())},
        )
        return _to_report_response(doc, report_type=report_type, viewer=user, include_approx_coords=True)

    def update_report_status(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        report_id: str,
        payload: ReportStatusUpdate,
        ip_address: str,
    ) -> ReportResponse:
        """
        Concurrency-safe transactional report status transition with status_history and audit logging.
        """
        clean_id = validate_firestore_id(report_id, field_name="report_id")
        collection = self._collection_for(report_type)
        doc_ref = self._db.collection(collection).document(clean_id)

        def _tx_update(transaction: Any) -> tuple[dict[str, Any], str]:
            snap = doc_ref.get(transaction=transaction) if transaction is not None else doc_ref.get()
            if not snap.exists:
                raise NotFoundError(f"{report_type.capitalize()} report '{clean_id}' not found.")

            data = snap.to_dict() or {}
            if user.role != UserRole.ADMIN and data.get("owner_uid") != user.uid:
                raise AuthorizationError("Only the report owner or an admin can change report status.")

            current_status = ReportStatus(str(data.get("status", ReportStatus.ACTIVE.value)))
            validate_status_transition(current_status, payload.status)

            now_iso = datetime.now(timezone.utc).isoformat()
            history = list(data.get("status_history") or [])
            if current_status != payload.status:
                history.append(
                    {
                        "from_status": current_status.value,
                        "to_status": payload.status.value,
                        "changed_by": user.uid,
                        "changed_at": now_iso,
                        "reason": payload.reason,
                    }
                )

            updates = {
                "status": payload.status.value,
                "status_history": history,
                "updated_at": now_iso,
            }
            if transaction is not None:
                transaction.update(doc_ref, updates)
            else:
                doc_ref.update(updates)
            data.update(updates)
            return data, current_status.value

        updated_doc, previous_status = self._db.run_transaction(_tx_update)
        if updated_doc.get("status") != ReportStatus.ACTIVE.value:
            from backend.services.matching_service import matching_service

            matching_service.remove_matches_for_report(report_type=report_type, report_id=clean_id)

        audit_logger.record(
            event_type="report_status_updated",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome=payload.status.value,
            metadata={
                "report_type": report_type,
                "from_status": previous_status,
                "to_status": payload.status.value,
                "reason": payload.reason,
            },
        )
        return _to_report_response(updated_doc, report_type=report_type, viewer=user)

    def delete_report(
        self,
        *,
        user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        report_id: str,
        ip_address: str,
    ) -> None:
        """Delete a report (and any attached private image) after verifying ownership or admin role."""
        clean_id = validate_firestore_id(report_id, field_name="report_id")
        collection = self._collection_for(report_type)
        doc = self._db.get_document(collection, clean_id)
        if doc is None:
            raise NotFoundError(f"{report_type.capitalize()} report '{clean_id}' not found.")

        if user.role != UserRole.ADMIN and doc.get("owner_uid") != user.uid:
            raise AuthorizationError("Only the report owner or an admin can delete this report.")

        image_id = doc.get("image_id")
        self._db.delete_document(collection, clean_id)
        from backend.services.matching_service import matching_service

        matching_service.remove_matches_for_report(report_type=report_type, report_id=clean_id)

        if image_id:
            storage_service.delete_orphan_image(
                user=user,
                image_id=str(image_id),
                ip_address=ip_address,
                reason="report_deleted",
            )

        audit_logger.record(
            event_type="report_deleted",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="deleted",
            metadata={"report_type": report_type},
        )

    def search_reports(
        self,
        *,
        user: AuthenticatedUser,
        filters: ReportSearchFilters,
    ) -> PaginatedReportsResponse:
        """
        Bounded, cursor-paginated public search over Firestore.

        Limitation Note: Cloud Firestore does not provide native full-text substring search across
        arbitrary prose fields. This method pushes indexed equality/range/token filters (`visibility`,
        `status`, `category`, `event_date`, and `search_tokens` array-contains for the first keyword
        token) to Firestore with `limit` and `start_after`, and refines multi-word keyword/location
        matches strictly within the bounded page without ever scanning the entire collection.
        """
        query_filters: list[tuple[str, str, Any]] = [
            ("visibility", "==", ReportVisibility.PUBLIC_SUMMARY.value)
        ]
        if filters.status is not None:
            query_filters.append(("status", "==", filters.status.value))
        if filters.category is not None:
            query_filters.append(("category", "==", filters.category.value))
        if filters.date_from is not None:
            query_filters.append(("event_date", ">=", filters.date_from.isoformat()))
        if filters.date_to is not None:
            query_filters.append(("event_date", "<=", filters.date_to.isoformat()))

        keyword_tokens = TOKEN_PATTERN.findall(filters.keyword.lower()) if filters.keyword else []
        if keyword_tokens:
            query_filters.append(("search_tokens", "array_contains", keyword_tokens[0]))

        needs_post_filter = len(keyword_tokens) > 1 or bool(filters.location_query)
        collection_name = self._collection_for(filters.report_type)

        if not needs_post_filter:
            docs, next_cursor = self._db.query_documents(
                collection_name,
                filters=query_filters,
                order_by_field="created_at",
                descending=(filters.sort_order == "desc"),
                limit=filters.limit,
                cursor_id=filters.cursor,
            )
        else:
            docs = []
            batch_cursor = filters.cursor
            next_cursor = None
            for _ in range(3):
                batch_docs, batch_next = self._db.query_documents(
                    collection_name,
                    filters=query_filters,
                    order_by_field="created_at",
                    descending=(filters.sort_order == "desc"),
                    limit=filters.limit,
                    cursor_id=batch_cursor,
                )
                filtered_batch = batch_docs
                if len(keyword_tokens) > 1:
                    filtered_batch = [
                        d
                        for d in filtered_batch
                        if all(
                            tok
                            in f"{d.get('item_name', '')} {d.get('description', '')} {d.get('public_location', '')}".lower()
                            for tok in keyword_tokens
                        )
                    ]
                if filters.location_query:
                    needle = filters.location_query.lower()
                    filtered_batch = [
                        d
                        for d in filtered_batch
                        if needle
                        in str(d.get("public_location") or _mask_public_location(str(d.get("location", "")))).lower()
                    ]

                docs.extend(filtered_batch)
                if len(docs) >= filters.limit:
                    overflow = len(docs) > filters.limit
                    docs = docs[: filters.limit]
                    last_returned = docs[-1]
                    last_id = str(last_returned.get("report_id") or last_returned.get("id"))
                    has_remaining_in_batch = bool(batch_docs) and (
                        str(batch_docs[-1].get("report_id") or batch_docs[-1].get("id")) != last_id
                    )
                    next_cursor = last_id if (overflow or has_remaining_in_batch or batch_next) else None
                    break
                if not batch_next:
                    next_cursor = None
                    break
                batch_cursor = batch_next
                next_cursor = batch_next

        # Public search always projects with a non-privileged summary view
        public_viewer = AuthenticatedUser(
            uid="__public_search__",
            email=None,
            email_verified=True,
            role=UserRole.STUDENT,
            auth_source=user.auth_source,
            claims={},
        )
        items = [_to_report_response(d, report_type=filters.report_type, viewer=public_viewer) for d in docs]
        return PaginatedReportsResponse(items=items, next_cursor=next_cursor, count=len(items))

    def admin_moderate_report(
        self,
        *,
        admin_user: AuthenticatedUser,
        report_type: Literal["lost", "found"],
        report_id: str,
        decision: str,
        reason: str,
        ip_address: str,
    ) -> dict[str, Any]:
        """Admin moderation action on a lost or found report with audit logging."""
        clean_id = validate_firestore_id(report_id, field_name="report_id")
        collection = self._collection_for(report_type)
        doc = self._db.get_document(collection, clean_id)
        if doc is None:
            raise NotFoundError(f"{report_type.capitalize()} report '{clean_id}' not found.")

        now_iso = datetime.now(timezone.utc).isoformat()
        updates: dict[str, Any] = {
            "moderation_decision": decision,
            "moderation_reason": reason,
            "moderated_by": admin_user.uid,
            "moderated_at": now_iso,
            "updated_at": now_iso,
        }
        if decision == "reject":
            updates["status"] = ReportStatus.CLOSED.value
            updates["visibility"] = ReportVisibility.PRIVATE.value

        self._db.update_document(collection, clean_id, updates)
        if decision == "reject":
            from backend.services.matching_service import matching_service

            matching_service.remove_matches_for_report(report_type=report_type, report_id=clean_id)

        if decision == "flag_suspicious":
            alert_id = f"ALT-{uuid.uuid4().hex[:12]}"
            self._db.set_document(
                COLLECTIONS["security_alerts"],
                alert_id,
                {
                    "id": alert_id,
                    "alert_type": "suspicious_report_flagged",
                    "severity": "medium",
                    "target_uid": doc.get("owner_uid"),
                    "ip_address": ip_address,
                    "summary": f"Report {clean_id} flagged for human review by admin.",
                    "details": {"report_id": clean_id, "report_type": report_type, "reason": reason},
                    "status": "open",
                    "requires_human_review": True,
                    "auto_ban_applied": False,
                    "created_at_utc": now_iso,
                },
            )

        owner_uid = doc.get("owner_uid")
        if owner_uid:
            notif_id = f"NTF-{uuid.uuid4().hex[:12]}"
            self._db.set_document(
                "notifications",
                notif_id,
                {
                    "id": notif_id,
                    "recipient_uid": str(owner_uid),
                    "event_type": "report_moderated",
                    "title": f"Report {clean_id} Moderation Update",
                    "message": f"An administrator marked your {report_type} report as '{decision}': {reason}",
                    "target_id": clean_id,
                    "read": False,
                    "created_at_utc": now_iso,
                },
            )

        audit_logger.record(
            event_type="admin_moderation",
            actor_uid=admin_user.uid,
            actor_role=admin_user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome=decision,
            metadata={"report_type": report_type, "reason": reason},
        )
        return {"report_id": clean_id, "report_type": report_type, "decision": decision}


report_service = ReportService()
