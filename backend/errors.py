"""Reusable application exceptions and FastAPI error handlers."""

from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

HTTP_422_STATUS = getattr(
    status,
    "HTTP_422_UNPROCESSABLE_CONTENT",
    422,
)


class AppError(Exception):
    """Base exception for predictable, structured API errors."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "internal_error",
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details
        self.headers = headers


class ConfigurationError(AppError):
    """Raised when a required service or credential is missing or invalid."""

    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(
            message,
            code="configuration_error",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            details=details,
        )


class AuthenticationError(AppError):
    """Raised when authentication credentials are missing, expired, revoked, or invalid."""

    def __init__(self, message: str = "Authentication required.", details: Any = None) -> None:
        super().__init__(
            message,
            code="authentication_error",
            status_code=status.HTTP_401_UNAUTHORIZED,
            details=details,
            headers={"WWW-Authenticate": "Bearer"},
        )


class AuthorizationError(AppError):
    """Raised when an authenticated user lacks permission for an action."""

    def __init__(self, message: str = "Insufficient permissions.", details: Any = None) -> None:
        super().__init__(
            message,
            code="authorization_error",
            status_code=status.HTTP_403_FORBIDDEN,
            details=details,
        )


class NotFoundError(AppError):
    """Raised when a requested resource does not exist."""

    def __init__(self, message: str = "Resource not found.", details: Any = None) -> None:
        super().__init__(
            message,
            code="not_found",
            status_code=status.HTTP_404_NOT_FOUND,
            details=details,
        )


class ConflictError(AppError):
    """Raised when a state conflict or duplicate creation occurs."""

    def __init__(self, message: str = "Resource conflict.", details: Any = None) -> None:
        super().__init__(
            message,
            code="conflict_error",
            status_code=status.HTTP_409_CONFLICT,
            details=details,
        )


class ValidationError(AppError):
    """Raised when domain or input validation fails."""

    def __init__(self, message: str = "Validation failed.", details: Any = None) -> None:
        super().__init__(
            message,
            code="validation_error",
            status_code=HTTP_422_STATUS,
            details=details,
        )


class InvalidOperationError(AppError):
    """Raised when a client requests a semantically invalid operation (HTTP 400)."""

    def __init__(self, message: str = "Invalid operation.", details: Any = None) -> None:
        super().__init__(
            message,
            code="invalid_operation",
            status_code=status.HTTP_400_BAD_REQUEST,
            details=details,
        )


class PayloadTooLargeError(AppError):
    """Raised when request body or upload exceeds configured size limits."""

    def __init__(self, message: str = "Request payload exceeds maximum limit.", details: Any = None) -> None:
        super().__init__(
            message,
            code="payload_too_large",
            status_code=status.HTTP_413_CONTENT_TOO_LARGE
            if hasattr(status, "HTTP_413_CONTENT_TOO_LARGE")
            else 413,
            details=details,
        )


class RateLimitError(AppError):
    """Raised when client exceeds allowed request rate."""

    def __init__(
        self,
        message: str = "Too many requests. Please try again later.",
        *,
        retry_after: int = 60,
        details: Any = None,
    ) -> None:
        super().__init__(
            message,
            code="rate_limit_exceeded",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            details=details,
            headers={"Retry-After": str(retry_after)},
        )


class ExternalServiceError(AppError):
    """Raised when an upstream API (Gemini, Vision, Maps, n8n, Firebase) fails."""

    def __init__(self, service: str, message: str, details: Any = None) -> None:
        super().__init__(
            f"{service}: {message}",
            code="external_service_error",
            status_code=status.HTTP_502_BAD_GATEWAY,
            details=details,
        )


def _error_payload(
    request: Request,
    *,
    code: str,
    message: str,
    details: Any = None,
) -> dict[str, Any]:
    """Build a uniform, safe error response payload."""
    request_id = getattr(request.state, "request_id", None)
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details,
            "request_id": request_id,
        }
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Attach global exception handlers to the FastAPI application."""

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(
                request,
                code=exc.code,
                message=exc.message,
                details=exc.details,
            ),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_errors = [
            {
                "loc": list(err.get("loc", [])),
                "msg": str(err.get("msg", "Invalid input.")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=HTTP_422_STATUS,
            content=_error_payload(
                request,
                code="request_validation_error",
                message="Request validation failed.",
                details=safe_errors,
            ),
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(
                request,
                code="http_error",
                message=str(exc.detail),
            ),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_payload(
                request,
                code="internal_server_error",
                message="An unexpected internal error occurred.",
            ),
        )
