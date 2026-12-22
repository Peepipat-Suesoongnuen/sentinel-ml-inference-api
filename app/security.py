"""Security controls: API Key authentication, rate limiting, and audit logging."""

from __future__ import annotations

import hashlib
import hmac
import math
import threading
import time
from collections import defaultdict, deque
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.db_models import SecurityAuditLog

DbSession = Annotated[Session, Depends(get_db)]


def get_source_ip(request: Request) -> str:
    """Extract client source IP safely."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def derive_client_id(api_key: str) -> str:
    """Derive a non-reversible client identifier from an API key (never store raw key)."""
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
    return f"client-{digest}"


def record_security_event(
    db: Session,
    *,
    event_type: str,
    endpoint: str,
    source_ip: str,
    http_status: int,
    detail: str,
) -> None:
    """Persist a redacted security audit event to SQLite."""
    entry = SecurityAuditLog(
        event_type=event_type,
        endpoint=endpoint,
        source_ip=source_ip,
        http_status=http_status,
        detail=detail,
    )
    db.add(entry)
    db.commit()


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def check(
        self, key: str, max_requests: int, window_seconds: int
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            bucket = self._requests[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= max_requests:
                retry_after = max(1, math.ceil(window_seconds - (now - bucket[0])))
                return False, retry_after

            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (used in tests)."""
        with self._lock:
            self._requests.clear()


rate_limiter = SlidingWindowRateLimiter()


def require_api_key(
    request: Request,
    db: DbSession,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> str:
    """Validate X-API-Key using constant-time comparison and log auth failures."""
    settings = get_settings()
    source_ip = get_source_ip(request)
    endpoint = request.url.path

    if not x_api_key:
        record_security_event(
            db,
            event_type="AUTH_MISSING",
            endpoint=endpoint,
            source_ip=source_ip,
            http_status=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "AUTH_MISSING",
                "message": "Missing X-API-Key header.",
            },
        )

    expected_key = settings.sentinel_api_key
    if not expected_key or not hmac.compare_digest(x_api_key, expected_key):
        record_security_event(
            db,
            event_type="AUTH_INVALID",
            endpoint=endpoint,
            source_ip=source_ip,
            http_status=status.HTTP_403_FORBIDDEN,
            detail="Invalid X-API-Key header (redacted).",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "AUTH_INVALID",
                "message": "Invalid API key.",
            },
        )

    client_id = derive_client_id(x_api_key)
    request.state.client_id = client_id
    return client_id


def enforce_rate_limit(request: Request, db: DbSession) -> None:
    """Enforce per-IP sliding-window rate limit and log 429 events."""
    settings = get_settings()
    source_ip = get_source_ip(request)
    allowed, retry_after = rate_limiter.check(
        key=source_ip,
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    if not allowed:
        record_security_event(
            db,
            event_type="RATE_LIMITED",
            endpoint=request.url.path,
            source_ip=source_ip,
            http_status=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Rate limit exceeded ({settings.rate_limit_requests} req / "
                f"{settings.rate_limit_window_seconds}s)."
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error_code": "RATE_LIMIT_EXCEEDED",
                "message": "Too many requests. Please try again later.",
            },
            headers={"Retry-After": str(retry_after)},
        )
