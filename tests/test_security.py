"""Security control tests: API Key auth, redaction, rate limiting, and headers."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.db_models import InferenceLog, SecurityAuditLog
from tests.conftest import TEST_API_KEY

SAMPLE_PAYLOAD = {
    "request_rate_per_min": 42.5,
    "payload_bytes": 1280,
    "error_rate": 0.02,
    "session_duration_sec": 185.0,
}

EXPECTED_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def _assert_security_headers(headers) -> None:
    for name, expected in EXPECTED_SECURITY_HEADERS.items():
        assert headers.get(name) == expected
    assert headers.get("X-Request-ID")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/predict"),
        ("GET", "/metrics"),
        ("GET", "/audit/recent"),
    ],
)
def test_missing_api_key_returns_401_and_audits(
    client: TestClient,
    test_db_session_factory: sessionmaker[Session],
    method: str,
    path: str,
) -> None:
    kwargs = {"json": SAMPLE_PAYLOAD} if method == "POST" else {}
    response = client.request(method, path, **kwargs)
    assert response.status_code == 401
    assert response.json()["error_code"] == "AUTH_MISSING"
    _assert_security_headers(response.headers)

    with test_db_session_factory() as db:
        rows = db.execute(select(SecurityAuditLog)).scalars().all()
        assert any(
            row.event_type == "AUTH_MISSING"
            and row.endpoint == path
            and row.http_status == 401
            for row in rows
        )


def test_invalid_api_key_returns_403_and_redacts_secret(
    client: TestClient,
    test_db_session_factory: sessionmaker[Session],
) -> None:
    wrong_secret = "super-wrong-secret-key-should-never-be-logged"
    response = client.post(
        "/predict",
        json=SAMPLE_PAYLOAD,
        headers={"X-API-Key": wrong_secret},
    )
    assert response.status_code == 403
    assert response.json()["error_code"] == "AUTH_INVALID"
    _assert_security_headers(response.headers)

    with test_db_session_factory() as db:
        rows = db.execute(select(SecurityAuditLog)).scalars().all()
        assert len(rows) == 1
        assert rows[0].event_type == "AUTH_INVALID"
        assert rows[0].http_status == 403
        assert wrong_secret not in rows[0].detail


def test_valid_api_key_never_stored_raw_in_inference_logs(
    client: TestClient,
    auth_headers: dict[str, str],
    test_db_session_factory: sessionmaker[Session],
) -> None:
    response = client.post("/predict", json=SAMPLE_PAYLOAD, headers=auth_headers)
    assert response.status_code == 200
    _assert_security_headers(response.headers)

    with test_db_session_factory() as db:
        rows = db.execute(select(InferenceLog)).scalars().all()
        assert len(rows) == 1
        assert rows[0].client_id.startswith("client-")
        assert TEST_API_KEY not in rows[0].client_id
        assert TEST_API_KEY not in rows[0].input_summary


def test_rate_limit_returns_429_with_retry_after_and_audits(
    client: TestClient,
    auth_headers: dict[str, str],
    test_db_session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    get_settings.cache_clear()

    for _ in range(3):
        ok = client.post("/predict", json=SAMPLE_PAYLOAD, headers=auth_headers)
        assert ok.status_code == 200

    blocked = client.post("/predict", json=SAMPLE_PAYLOAD, headers=auth_headers)
    assert blocked.status_code == 429
    assert blocked.json()["error_code"] == "RATE_LIMIT_EXCEEDED"
    assert int(blocked.headers["Retry-After"]) >= 1
    _assert_security_headers(blocked.headers)

    with test_db_session_factory() as db:
        rows = db.execute(select(SecurityAuditLog)).scalars().all()
        assert any(
            row.event_type == "RATE_LIMITED" and row.http_status == 429
            for row in rows
        )
