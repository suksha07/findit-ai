"""Security middleware, rate limiting, CSRF, injection/XSS guards, and secure image validation."""

from collections import defaultdict, deque
from dataclasses import dataclass
import html
from pathlib import Path
import re
import secrets
import socket
import struct
import threading
import time
import uuid

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.config import Settings, get_settings
from backend.errors import AuthorizationError, PayloadTooLargeError, RateLimitError, ValidationError

FILENAME_SAFE_PATTERN = re.compile(r"[^A-Za-z0-9._-]+")
FIRESTORE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
NOSQL_OPERATOR_PATTERN = re.compile(r"(?:^|\s)\$(?:where|ne|gt|gte|lt|lte|in|nin|regex|or|and)\b", re.IGNORECASE)
SQL_INJECTION_PATTERN = re.compile(
    r"(?:\bunion\s+select\b|\bdrop\s+table\b|;\s*delete\s+from\b|--\s*$)",
    re.IGNORECASE,
)

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SUSPICIOUS_EMBEDDED_PATTERNS = (
    b"<script",
    b"<?php",
    b"#!/bin/",
    EICAR_SIGNATURE,
)

CANONICAL_IMAGE_FORMATS: dict[str, tuple[str, str]] = {
    "jpeg": (".jpg", "image/jpeg"),
    "png": (".png", "image/png"),
    "webp": (".webp", "image/webp"),
}

SESSION_COOKIE_NAME = "findit_session"
CSRF_COOKIE_NAME = "findit_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


@dataclass(frozen=True)
class ValidatedImageUpload:
    """Verified image payload ready for private Firebase Storage upload."""

    random_filename: str
    detected_format: str
    content_type: str
    size_bytes: int
    scan_status: str
    content: bytes


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by scope + client IP."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, *, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record an event if under limit; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (for testing)."""
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def get_client_ip(request: Request) -> str:
    """Extract client IP safely, respecting X-Forwarded-For first hop when present."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def rate_limit_dependency(
    *,
    scope: str,
    limit: int | None = None,
    window_seconds: int | None = None,
):
    """
    Build a FastAPI route dependency enforcing sliding-window rate limits per IP.

    Deployment limitation: `SlidingWindowRateLimiter` stores windows in process memory;
    multi-worker or multi-instance production deployments require Redis/Cloud Armor.
    """

    async def _enforce(
        request: Request,
        settings: Settings = Depends(get_settings),
    ) -> None:
        effective_limit = limit or settings.auth_rate_limit_requests
        effective_window = window_seconds or settings.auth_rate_limit_window_seconds
        client_ip = get_client_ip(request)
        allowed, retry_after = rate_limiter.check(
            f"{scope}:ip:{client_ip}",
            limit=effective_limit,
            window_seconds=effective_window,
        )
        if not allowed:
            raise RateLimitError(
                f"Rate limit exceeded for {scope}. Please retry after {retry_after}s.",
                retry_after=retry_after,
            )

    return _enforce


def check_user_and_ip_rate_limit(
    *,
    scope: str,
    request: Request,
    uid: str,
    limit: int,
    window_seconds: int,
) -> None:
    """
    Enforce sliding-window limits on BOTH authenticated user UID and client IP.
    Note: uses process-local memory; replace with distributed backend for multi-worker production.
    """
    client_ip = get_client_ip(request)
    for bucket_key in (f"{scope}:uid:{uid}", f"{scope}:ip:{client_ip}"):
        allowed, retry_after = rate_limiter.check(
            bucket_key,
            limit=limit,
            window_seconds=window_seconds,
        )
        if not allowed:
            raise RateLimitError(
                f"Rate limit exceeded for {scope}. Please retry after {retry_after}s.",
                retry_after=retry_after,
            )


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized HTTP request payloads before full memory buffering."""

    def __init__(self, app: FastAPI, *, max_bytes: int) -> None:
        super().__init__(app)
        self._max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                declared = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"error": {"code": "invalid_content_length", "message": "Invalid Content-Length header."}},
                )
            if declared > self._max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "payload_too_large",
                            "message": f"Request exceeds maximum allowed size of {self._max_bytes // (1024 * 1024)} MB.",
                            "details": {"max_bytes": self._max_bytes},
                        }
                    },
                )
        body = await request.body()
        if len(body) > self._max_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "code": "payload_too_large",
                        "message": f"Request exceeds maximum allowed size of {self._max_bytes // (1024 * 1024)} MB.",
                        "details": {"max_bytes": self._max_bytes},
                    }
                },
            )
        return await call_next(request)


class GlobalRateLimitMiddleware(BaseHTTPMiddleware):
    """Apply baseline per-IP rate limiting across all API endpoints."""

    def __init__(self, app: FastAPI, *, settings: Settings) -> None:
        super().__init__(app)
        self._settings = settings

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        if request.url.path.startswith(self._settings.api_v1_prefix):
            ip = get_client_ip(request)
            allowed, retry_after = rate_limiter.check(
                f"api_global:{ip}",
                limit=self._settings.rate_limit_requests,
                window_seconds=self._settings.rate_limit_window_seconds,
            )
            if not allowed:
                request_id = getattr(request.state, "request_id", None)
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "error": {
                            "code": "rate_limit_exceeded",
                            "message": "Too many API requests. Please slow down.",
                            "details": {"retry_after_seconds": retry_after},
                            "request_id": request_id,
                        }
                    },
                )
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened security headers, CSP, and a unique request ID to every HTTP response."""

    def __init__(self, app: FastAPI, *, settings: Settings) -> None:
        super().__init__(app)
        self._settings = settings

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(self)"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob: https://storage.googleapis.com https://maps.googleapis.com https://maps.gstatic.com; "
            "script-src 'self' https://www.gstatic.com https://apis.google.com https://maps.googleapis.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://maps.googleapis.com; "
            "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if request.url.path.startswith(f"{self._settings.api_v1_prefix}/auth") or request.url.path.startswith(
            f"{self._settings.api_v1_prefix}/admin"
        ):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"

        if self._settings.is_https_enforced:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


def configure_security(app: FastAPI, settings: Settings) -> None:
    """Register HTTPS redirect (when enabled), size limits, rate limiting, security headers, and CORS."""
    if settings.is_https_enforced:
        app.add_middleware(HTTPSRedirectMiddleware)

    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=settings.max_request_size_bytes)
    app.add_middleware(GlobalRateLimitMiddleware, settings=settings)
    app.add_middleware(SecurityHeadersMiddleware, settings=settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID"],
    )


def generate_csrf_token() -> str:
    """Generate a cryptographically random CSRF token."""
    return secrets.token_urlsafe(32)


def verify_csrf_for_cookie_auth(request: Request) -> None:
    """Enforce double-submit CSRF token validation on mutating cookie-authenticated requests."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    header_token = request.headers.get(CSRF_HEADER_NAME)
    if not cookie_token or not header_token or not secrets.compare_digest(cookie_token, header_token):
        raise AuthorizationError("CSRF validation failed for cookie-authenticated request.")


def validate_firestore_id(resource_id: str, *, field_name: str = "id") -> str:
    """Reject path traversal or NoSQL operator characters in document identifiers."""
    cleaned = resource_id.strip()
    if not FIRESTORE_ID_PATTERN.fullmatch(cleaned):
        raise ValidationError(f"Invalid {field_name} format.")
    return cleaned


def sanitize_text_input(value: str, *, field_name: str = "input", allow_newlines: bool = True) -> str:
    """Check for SQL/NoSQL injection patterns and escape HTML/XSS control payloads."""
    if "\x00" in value:
        raise ValidationError(f"{field_name} contains invalid null bytes.")
    if NOSQL_OPERATOR_PATTERN.search(value) or SQL_INJECTION_PATTERN.search(value):
        raise ValidationError(f"{field_name} contains disallowed query operator syntax.")
    normalized = value.strip() if allow_newlines else " ".join(value.split())
    return html.escape(normalized, quote=True)


def sanitize_filename(filename: str) -> str:
    """Return a path-safe filename stripped of directory components."""
    if not filename or "\x00" in filename or ".." in filename or "/" in filename or "\\" in filename:
        raise ValidationError("Invalid filename: path traversal sequences or empty names are forbidden.")
    base_name = Path(filename).name.strip()
    cleaned = FILENAME_SAFE_PATTERN.sub("_", base_name)
    if not cleaned or cleaned in {".", ".."}:
        raise ValidationError("Invalid upload filename.")
    return cleaned


def validate_upload_metadata(filename: str, size_bytes: int, settings: Settings) -> str:
    """Validate uploaded filename extension and payload size against configured limits."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower().lstrip(".")
    if ext not in settings.allowed_extensions_set:
        raise ValidationError(
            f"Unsupported file extension '.{ext}'. Only JPEG, PNG, and WEBP are allowed.",
            details={"allowed_extensions": sorted(settings.allowed_extensions_set)},
        )
    if size_bytes <= 0:
        raise ValidationError("Uploaded file is empty.")
    if size_bytes > settings.max_upload_size_bytes:
        raise PayloadTooLargeError(
            f"File exceeds maximum size of {settings.max_upload_size_mb} MB.",
            details={"max_upload_size_bytes": settings.max_upload_size_bytes},
        )
    return safe_name


def detect_image_magic_bytes(content: bytes) -> str | None:
    """Inspect binary file header to identify actual JPEG, PNG, or WEBP format."""
    if len(content) < 12:
        return None
    if content[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if content[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if content[:4] == b"RIFF" and content[8:12] == b"WEBP":
        return "webp"
    return None


def scan_bytes_for_malware(content: bytes, settings: Settings) -> str:
    """
    Scan uploaded bytes for known embedded payloads/EICAR and optionally query ClamAV daemon.
    Raises ValidationError if malicious signatures are detected.
    """
    lowered = content.lower()
    for sig in SUSPICIOUS_EMBEDDED_PATTERNS:
        if sig.lower() in lowered:
            raise ValidationError("Uploaded file failed malware and polyglot security scan.")

    # Optional ClamAV clamd INSTREAM check when CLAMAV_HOST is configured
    host = settings.clamav_host.strip()
    if host:
        try:
            with socket.create_connection((host, settings.clamav_port), timeout=5) as sock:
                sock.sendall(b"zINSTREAM\x00")
                chunk_size = 8192
                for offset in range(0, len(content), chunk_size):
                    chunk = content[offset : offset + chunk_size]
                    sock.sendall(struct.pack("!I", len(chunk)) + chunk)
                sock.sendall(struct.pack("!I", 0))
                reply = sock.recv(1024).decode("utf-8", errors="replace").strip("\x00 \r\n")
                if "FOUND" in reply:
                    raise ValidationError("Uploaded file rejected by ClamAV malware scan.")
                return "clamav_clean"
        except ValidationError:
            raise
        except OSError:
            return "heuristic_clean_clamav_unreachable"

    return "heuristic_clean"


def validate_and_scan_image(
    *,
    filename: str,
    declared_content_type: str | None,
    content: bytes,
    settings: Settings,
) -> ValidatedImageUpload:
    """Validate extension, 5 MB limit, magic bytes, malware scan, and generate a random filename."""
    validate_upload_metadata(filename, len(content), settings)
    detected = detect_image_magic_bytes(content)
    if detected is None:
        raise ValidationError(
            "Invalid image file content. Binary header does not match JPEG, PNG, or WEBP."
        )

    canonical_ext, canonical_mime = CANONICAL_IMAGE_FORMATS[detected]
    if declared_content_type:
        cleaned_mime = declared_content_type.split(";")[0].strip().lower()
        allowed_mimes = {"image/jpeg", "image/jpg", "image/png", "image/webp"}
        if cleaned_mime not in allowed_mimes:
            raise ValidationError("Unsupported declared Content-Type for image upload.")

    scan_status = scan_bytes_for_malware(content, settings)
    random_name = f"{uuid.uuid4().hex}{canonical_ext}"

    return ValidatedImageUpload(
        random_filename=random_name,
        detected_format=detected,
        content_type=canonical_mime,
        size_bytes=len(content),
        scan_status=scan_status,
        content=content,
    )
