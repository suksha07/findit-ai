"""Reusable Cloud Firestore database service layer with pagination, transactions, and error handling."""

from typing import Any, Callable, TypeVar

from firebase_admin import firestore as fb_firestore

from backend.errors import ConfigurationError, ExternalServiceError, InvalidOperationError
from backend.firebase import FirebaseManager, firebase_manager

T = TypeVar("T")

COLLECTIONS = {
    "users": "users",
    "lost_reports": "lost_reports",
    "found_reports": "found_reports",
    "matches": "matches",
    "claims": "claims",
    "recoveries": "recoveries",
    "notifications": "notifications",
    "private_images": "private_images",
    "security_activity_logs": "security_activity_logs",
    "security_alerts": "security_alerts",
}


class FirestoreDatabase:
    """Reusable Cloud Firestore repository wrapper with typed error handling and query helpers."""

    def __init__(self, manager: FirebaseManager = firebase_manager) -> None:
        self._manager = manager

    @property
    def client(self) -> Any:
        """Return an active Firestore client (raises ConfigurationError if unconfigured)."""
        return self._manager.get_firestore()

    def collection(self, name: str) -> Any:
        """Return a Firestore collection reference."""
        return self.client.collection(name)

    def get_document(self, collection_name: str, document_id: str) -> dict[str, Any] | None:
        """Fetch a single document by ID, returning None if absent."""
        try:
            snap = self.collection(collection_name).document(document_id).get()
            if not snap.exists:
                return None
            data = snap.to_dict() or {}
            data.setdefault("report_id", snap.id)
            return data
        except ConfigurationError:
            raise
        except Exception as exc:
            raise ExternalServiceError("Firestore", f"Failed reading document: {exc}") from exc

    def set_document(self, collection_name: str, document_id: str, data: dict[str, Any]) -> None:
        """Create or overwrite a document by ID."""
        try:
            self.collection(collection_name).document(document_id).set(data)
        except ConfigurationError:
            raise
        except Exception as exc:
            raise ExternalServiceError("Firestore", f"Failed writing document: {exc}") from exc

    def update_document(self, collection_name: str, document_id: str, updates: dict[str, Any]) -> None:
        """Apply partial updates to an existing document."""
        try:
            self.collection(collection_name).document(document_id).update(updates)
        except ConfigurationError:
            raise
        except Exception as exc:
            raise ExternalServiceError("Firestore", f"Failed updating document: {exc}") from exc

    def delete_document(self, collection_name: str, document_id: str) -> None:
        """Delete a document by ID."""
        try:
            self.collection(collection_name).document(document_id).delete()
        except ConfigurationError:
            raise
        except Exception as exc:
            raise ExternalServiceError("Firestore", f"Failed deleting document: {exc}") from exc

    def run_transaction(self, fn: Callable[[Any], T]) -> T:
        """
        Execute a concurrency-safe Firestore transaction when backed by Google Cloud Firestore,
        or pass a transaction-compatible wrapper for mocked test clients.
        """
        client = self.client
        if hasattr(client, "transaction"):
            transaction = client.transaction()
            transactional_fn = fb_firestore.transactional(fn)
            return transactional_fn(transaction)
        return fn(None)

    def query_documents(
        self,
        collection_name: str,
        *,
        filters: list[tuple[str, str, Any]] | None = None,
        order_by_field: str | None = None,
        descending: bool = True,
        limit: int = 20,
        cursor_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """
        Execute a bounded Firestore query with server-side filtering and cursor pagination.
        Avoids scanning the entire database.
        """
        try:
            query: Any = self.collection(collection_name)
            for field_name, op, value in filters or []:
                query = query.where(field_name, op, value)

            if order_by_field and hasattr(query, "order_by"):
                direction = "DESCENDING" if descending else "ASCENDING"
                query = query.order_by(order_by_field, direction=direction)

            if cursor_id and hasattr(query, "start_after"):
                cursor_snap = self.collection(collection_name).document(cursor_id).get()
                if not cursor_snap.exists:
                    raise InvalidOperationError(f"Invalid pagination cursor '{cursor_id}'.")
                cursor_data = cursor_snap.to_dict() or {}
                for field_name, op, value in filters or []:
                    if op == "==" and cursor_data.get(field_name) != value:
                        raise InvalidOperationError(
                            f"Invalid pagination cursor '{cursor_id}' for the current query scope."
                        )
                query = query.start_after(cursor_snap)

            docs = list(query.limit(limit + 1).stream())
            has_more = len(docs) > limit
            page_docs = docs[:limit]

            results = []
            for snap in page_docs:
                item = snap.to_dict() or {}
                item.setdefault("id", snap.id)
                results.append(item)

            next_cursor = (results[-1].get("report_id") or results[-1].get("id")) if has_more and results else None
            return results, next_cursor
        except (ConfigurationError, InvalidOperationError):
            raise
        except Exception as exc:
            raise ExternalServiceError("Firestore", f"Failed querying collection '{collection_name}': {exc}") from exc


database = FirestoreDatabase()


def get_database() -> FirestoreDatabase:
    """FastAPI dependency provider for FirestoreDatabase."""
    return database
