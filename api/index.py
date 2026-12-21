"""Vercel serverless ASGI entrypoint for FindIt.AI FastAPI backend."""

from backend.main import app

__all__ = ["app"]
