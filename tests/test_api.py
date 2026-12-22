"""Functional and schema validation tests for SentinelML API endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

NORMAL_PAYLOAD = {
    "request_rate_per_min": 42.5,
    "payload_bytes": 1280,
    "error_rate": 0.02,
    "session_duration_sec": 185.0,
}

ANOMALY_PAYLOAD = {
    "request_rate_per_min": 650.0,
    "payload_bytes": 2_500_000,
    "error_rate": 0.75,
    "session_duration_sec": 2.0,
}


def test_health_endpoint_ok_without_auth(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body == {
        "status": "ok",
        "model_loaded": True,
        "model_version": "v1",
        "database": "connected",
    }


def test_predict_normal_traffic(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    response = client.post("/predict", json=NORMAL_PAYLOAD, headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["prediction"] == "normal"
    assert body["anomaly_score"] > 0
    assert body["model_version"] == "v1"
    assert body["latency_ms"] >= 0
    assert body["request_id"] == response.headers["X-Request-ID"]


def test_predict_anomaly_traffic(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    response = client.post("/predict", json=ANOMALY_PAYLOAD, headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["prediction"] == "anomaly"
    assert body["anomaly_score"] < 0
    assert body["model_version"] == "v1"


def test_predict_validation_error_returns_422_and_audits(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    invalid_payload = {
        "request_rate_per_min": 10.0,
        "payload_bytes": 500,
        "error_rate": 1.5,
        "session_duration_sec": 60.0,
    }
    response = client.post("/predict", json=invalid_payload, headers=auth_headers)
    assert response.status_code == 422
    body = response.json()
    assert body["error_code"] == "VALIDATION_ERROR"
    assert body["request_id"] == response.headers["X-Request-ID"]

    audit_resp = client.get("/audit/recent", headers=auth_headers)
    assert audit_resp.status_code == 200
    events = audit_resp.json()
    assert any(
        e["event_type"] == "VALIDATION_ERROR" and e["http_status"] == 422
        for e in events
    )


def test_metrics_reflects_predictions_and_security_events(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    assert client.post("/predict", json=NORMAL_PAYLOAD, headers=auth_headers).status_code == 200
    assert client.post("/predict", json=ANOMALY_PAYLOAD, headers=auth_headers).status_code == 200
    # Trigger 1 auth failure to verify security_events_total
    assert client.post("/predict", json=NORMAL_PAYLOAD).status_code == 401

    metrics_resp = client.get("/metrics", headers=auth_headers)
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()
    assert metrics["total_predictions"] == 2
    assert metrics["anomaly_count"] == 1
    assert metrics["anomaly_rate"] == 0.5
    assert metrics["avg_latency_ms"] >= 0
    assert metrics["security_events_total"] >= 1


def test_audit_recent_respects_limit_bounds(
    client: TestClient, auth_headers: dict[str, str]
) -> None:
    assert client.get("/audit/recent?limit=0", headers=auth_headers).status_code == 422
    assert client.get("/audit/recent?limit=101", headers=auth_headers).status_code == 422
    ok_resp = client.get("/audit/recent?limit=5", headers=auth_headers)
    assert ok_resp.status_code == 200
    assert isinstance(ok_resp.json(), list)
