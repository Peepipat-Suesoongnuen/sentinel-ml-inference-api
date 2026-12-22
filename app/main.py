"""FastAPI application entry point, lifespan, middleware, and error handlers."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import init_db
from app.model_service import model_service
from app.routes import router
from app.schemas import ErrorResponse

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite tables and load the ML model artifact at startup."""
    settings = get_settings()
    init_db()
    model_service.load(settings.model_path, settings.model_meta_path)
    yield


def _build_error_response(
    status_code: int,
    error_code: str,
    message: str,
    request_id: str,
) -> JSONResponse:
    body = ErrorResponse(
        error_code=error_code,
        message=message,
        request_id=request_id,
    )
    response = JSONResponse(status_code=status_code, content=body.model_dump())
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


def create_app() -> FastAPI:
    """Create and configure the SentinelML FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        description=(
            "Secure Anomaly Detection Inference API with Persistent Audit Logging "
            "& Automated DevSecOps CI/CD Pipeline"
        ),
        version="0.1.0",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def attach_request_id_and_security_headers(request: Request, call_next):
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        first_err = exc.errors()[0] if exc.errors() else {}
        field_loc = ".".join(str(part) for part in first_err.get("loc", []))
        err_msg = first_err.get("msg", "Invalid request payload.")
        message = f"{field_loc}: {err_msg}" if field_loc else err_msg
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            error_code="VALIDATION_ERROR",
            message=message,
            request_id=request_id,
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        request: Request, exc: HTTPException
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        if isinstance(exc.detail, dict):
            error_code = str(exc.detail.get("error_code", "HTTP_ERROR"))
            message = str(exc.detail.get("message", "Request failed."))
        else:
            error_code = "INVALID_REQUEST" if exc.status_code == 400 else "HTTP_ERROR"
            message = str(exc.detail)
        return _build_error_response(
            status_code=exc.status_code,
            error_code=error_code,
            message=message,
            request_id=request_id,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        logger.exception("Unhandled error for request_id=%s: %s", request_id, exc)
        return _build_error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="INTERNAL_ERROR",
            message="An internal server error occurred.",
            request_id=request_id,
        )

    app.include_router(router)
    return app


app = create_app()
