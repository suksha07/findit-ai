"""Private Firebase Storage image upload, ownership validation, orphan cleanup, and report image delivery."""

from datetime import datetime, timedelta, timezone
from typing import Any, Literal
import uuid

from backend.auth import AuthenticatedUser, UserRole
from backend.config import Settings
from backend.errors import AuthorizationError, InvalidOperationError, NotFoundError
from backend.firebase import FirebaseManager, firebase_manager
from backend.models.items import ImageUploadResponse
from backend.models.reports import ReportStatus, ReportVisibility
from backend.security import validate_and_scan_image, validate_firestore_id
from backend.services.audit_service import audit_logger


class PrivateStorageService:
    """Stores validated images in private Firebase Storage and gates access via Firestore ACLs."""

    COLLECTION = "private_images"

    def __init__(self, manager: FirebaseManager = firebase_manager) -> None:
        self._manager = manager

    def upload_item_image(
        self,
        *,
        user: AuthenticatedUser,
        filename: str,
        declared_content_type: str | None,
        content: bytes,
        item_scope: Literal["lost", "found", "claim_evidence"],
        ip_address: str,
        settings: Settings,
    ) -> ImageUploadResponse:
        """Validate, malware-scan, randomize filename, and upload image to private Firebase Storage."""
        try:
            validated = validate_and_scan_image(
                filename=filename,
                declared_content_type=declared_content_type,
                content=content,
                settings=settings,
            )
        except Exception as exc:
            audit_logger.record(
                event_type="upload_rejected",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                outcome="rejected",
                metadata={"reason": str(exc)},
            )
            raise

        bucket = self._manager.get_storage_bucket()
        db = self._manager.get_firestore()

        image_id = uuid.uuid4().hex
        storage_path = f"private/{item_scope}/{user.uid}/{validated.random_filename}"

        blob = bucket.blob(storage_path)
        blob.upload_from_string(validated.content, content_type=validated.content_type)

        db.collection(self.COLLECTION).document(image_id).set(
            {
                "image_id": image_id,
                "owner_uid": user.uid,
                "authorized_uids": [user.uid],
                "item_scope": item_scope,
                "storage_path": storage_path,
                "content_type": validated.content_type,
                "size_bytes": validated.size_bytes,
                "scan_status": validated.scan_status,
                "visibility": "private",
                "attached_report_id": None,
                "attached_report_type": None,
                "created_at_utc": datetime.now(timezone.utc).isoformat(),
            }
        )

        audit_logger.record(
            event_type="image_uploaded",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=image_id,
            outcome="success",
            metadata={"size_bytes": validated.size_bytes, "scan_status": validated.scan_status},
        )

        return ImageUploadResponse(
            image_id=image_id,
            storage_path=storage_path,
            content_type=validated.content_type,
            size_bytes=validated.size_bytes,
            scan_status=validated.scan_status,
            visibility="private",
        )

    def assert_user_owns_image(
        self,
        *,
        user: AuthenticatedUser,
        image_id: str,
        ip_address: str,
    ) -> dict[str, Any]:
        """Prevent users from attaching another user's private image or nonexistent images."""
        clean_id = validate_firestore_id(image_id, field_name="image_id")
        db = self._manager.get_firestore()
        doc = db.collection(self.COLLECTION).document(clean_id).get()
        if not doc.exists:
            raise InvalidOperationError(f"Referenced image_id '{clean_id}' does not exist.")

        data = doc.to_dict() or {}
        if user.role != UserRole.ADMIN and data.get("owner_uid") != user.uid:
            audit_logger.record(
                event_type="unauthorized_image_access",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                target_id=clean_id,
                outcome="denied",
                metadata={"context": "report_attachment"},
            )
            raise AuthorizationError("You cannot attach an image uploaded by another user.")

        if data.get("attached_report_id") or data.get("attached_claim_id"):
            raise InvalidOperationError("This image is already attached to an existing record.")

        return data

    def bind_image_to_claim(
        self,
        *,
        image_id: str,
        claim_id: str,
        claimant_uid: str,
        finder_uid: str | None,
    ) -> None:
        """Bind private evidence image to a claim and grant access strictly to claimant & reviewer."""
        clean_id = validate_firestore_id(image_id, field_name="image_id")
        db = self._manager.get_firestore()
        authorized = sorted({u for u in (claimant_uid, finder_uid) if u})
        db.collection(self.COLLECTION).document(clean_id).update(
            {
                "attached_claim_id": claim_id,
                "authorized_uids": authorized,
                "visibility": "private",
                "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            }
        )

    def get_claim_evidence_image_access(
        self,
        *,
        user: AuthenticatedUser,
        claim_data: dict[str, Any],
        ip_address: str,
    ) -> dict[str, Any]:
        """Deliver short-lived signed URL for private claim evidence strictly to claimant, finder reviewer, or Admin."""
        claim_id = str(claim_data.get("id") or "")
        image_id = claim_data.get("evidence_image_id")
        if not image_id:
            raise NotFoundError("This claim does not have an attached evidence image.")

        is_participant = user.uid in {claim_data.get("claimant_uid"), claim_data.get("finder_uid")}
        if user.role != UserRole.ADMIN and not is_participant:
            audit_logger.record(
                event_type="unauthorized_evidence_access",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                target_id=claim_id,
                outcome="denied",
            )
            raise AuthorizationError("You do not have permission to access this private evidence image.")

        db = self._manager.get_firestore()
        img_doc = db.collection(self.COLLECTION).document(str(image_id)).get()
        if not img_doc.exists:
            raise NotFoundError("Attached evidence image record not found.")

        img_data = img_doc.to_dict() or {}
        bucket = self._manager.get_storage_bucket()
        blob = bucket.blob(img_data["storage_path"])
        signed_url = blob.generate_signed_url(
            version="v4",
            expiration=timedelta(minutes=5),
            method="GET",
        )
        return {
            "claim_id": claim_id,
            "signed_url": signed_url,
            "expires_in_seconds": 300,
            "visibility": "private",
        }

    def bind_image_to_report(
        self,
        *,
        image_id: str,
        report_id: str,
        report_type: Literal["lost", "found"],
        visibility: ReportVisibility,
    ) -> None:
        """Associate an uploaded private image with its created report."""
        clean_id = validate_firestore_id(image_id, field_name="image_id")
        db = self._manager.get_firestore()
        db.collection(self.COLLECTION).document(clean_id).update(
            {
                "attached_report_id": report_id,
                "attached_report_type": report_type,
                "report_visibility": visibility.value,
                "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            }
        )

    def delete_orphan_image(
        self,
        *,
        user: AuthenticatedUser,
        image_id: str,
        ip_address: str,
        reason: str = "report_creation_failed",
    ) -> None:
        """Clean up an orphaned Firebase Storage blob and metadata record when report creation fails."""
        clean_id = validate_firestore_id(image_id, field_name="image_id")
        db = self._manager.get_firestore()
        ref = db.collection(self.COLLECTION).document(clean_id)
        doc = ref.get()
        if not doc.exists:
            return

        data = doc.to_dict() or {}
        if user.role != UserRole.ADMIN and data.get("owner_uid") != user.uid:
            return

        storage_path = data.get("storage_path")
        if storage_path:
            try:
                bucket = self._manager.get_storage_bucket()
                blob = bucket.blob(storage_path)
                if hasattr(blob, "delete"):
                    blob.delete()
            except Exception:
                pass

        if hasattr(ref, "delete"):
            ref.delete()

        audit_logger.record(
            event_type="orphan_image_cleaned",
            actor_uid=user.uid,
            actor_role=user.role.value,
            ip_address=ip_address,
            target_id=clean_id,
            outcome="cleaned",
            metadata={"reason": reason},
        )

    def get_signed_access_url(
        self,
        *,
        user: AuthenticatedUser,
        image_id: str,
        ip_address: str,
    ) -> dict[str, str]:
        """Verify caller permissions before issuing a short-lived signed URL for a private image."""
        clean_id = validate_firestore_id(image_id, field_name="image_id")
        db = self._manager.get_firestore()
        doc = db.collection(self.COLLECTION).document(clean_id).get()

        if not doc.exists:
            raise NotFoundError("Image record not found.")

        data = doc.to_dict() or {}
        owner_uid = data.get("owner_uid")
        authorized_uids = set(data.get("authorized_uids") or [])

        if user.role != UserRole.ADMIN and user.uid != owner_uid and user.uid not in authorized_uids:
            audit_logger.record(
                event_type="unauthorized_image_access",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                target_id=clean_id,
                outcome="denied",
            )
            raise AuthorizationError("You do not have permission to access this private image.")

        bucket = self._manager.get_storage_bucket()
        blob = bucket.blob(data["storage_path"])
        signed_url = blob.generate_signed_url(
            version="v4",
            expiration=timedelta(minutes=5),
            method="GET",
        )

        return {
            "image_id": clean_id,
            "signed_url": signed_url,
            "expires_in_seconds": "300",
        }

    def get_report_image_access(
        self,
        *,
        user: AuthenticatedUser,
        report_data: dict[str, Any],
        ip_address: str,
    ) -> dict[str, Any]:
        """
        Deliver short-lived signed URL for a report's photograph without exposing image_id publicly:
        - Public + Active report: authorized authenticated users may view the item photo.
        - Private or non-active report: only report owner or Admin may view.
        """
        report_id = str(report_data.get("report_id") or report_data.get("id") or "")
        image_id = report_data.get("image_id")
        if not image_id:
            raise NotFoundError("This report does not have an attached image.")

        visibility = str(report_data.get("visibility", ReportVisibility.PUBLIC_SUMMARY.value))
        status_val = str(report_data.get("status", ReportStatus.ACTIVE.value))
        is_public_active = (
            visibility == ReportVisibility.PUBLIC_SUMMARY.value
            and status_val == ReportStatus.ACTIVE.value
        )
        is_owner = report_data.get("owner_uid") == user.uid
        is_admin = user.role == UserRole.ADMIN

        if not is_public_active and not (is_owner or is_admin):
            audit_logger.record(
                event_type="unauthorized_image_access",
                actor_uid=user.uid,
                actor_role=user.role.value,
                ip_address=ip_address,
                target_id=report_id,
                outcome="denied",
                metadata={"reason": "private_or_inactive_report"},
            )
            raise AuthorizationError("You do not have permission to access this report's image.")

        db = self._manager.get_firestore()
        img_doc = db.collection(self.COLLECTION).document(str(image_id)).get()
        if not img_doc.exists:
            raise NotFoundError("Attached image record not found.")

        img_data = img_doc.to_dict() or {}
        bucket = self._manager.get_storage_bucket()
        blob = bucket.blob(img_data["storage_path"])
        signed_url = blob.generate_signed_url(
            version="v4",
            expiration=timedelta(minutes=5),
            method="GET",
        )

        return {
            "report_id": report_id,
            "signed_url": signed_url,
            "expires_in_seconds": 300,
            "visibility": visibility,
        }


storage_service = PrivateStorageService()
