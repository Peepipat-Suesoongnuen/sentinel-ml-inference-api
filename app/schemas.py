"""Pydantic v2 request, response, and error schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """Health check response payload."""

    status: Literal["ok", "degraded"]
    model_loaded: bool
    model_version: str | None
    database: Literal["connected", "disconnected"]


class PredictRequest(BaseModel):
    """Validated feature vector for anomaly detection."""

    request_rate_per_min: float = Field(
        ..., ge=0.0, description="Observed request rate per minute"
    )
    payload_bytes: int = Field(
        ..., ge=0, le=10_000_000, description="Request payload size in bytes"
    )
    error_rate: float = Field(
        ..., ge=0.0, le=1.0, description="Observed error ratio in [0.0, 1.0]"
    )
    session_duration_sec: float = Field(
        ..., ge=0.0, description="Session duration in seconds"
    )


class PredictResponse(BaseModel):
    """Inference prediction response payload."""

    request_id: str
    prediction: Literal["normal", "anomaly"]
    anomaly_score: float
    model_version: str
    latency_ms: float


class MetricsResponse(BaseModel):
    """Aggregated telemetry and security metrics."""

    total_predictions: int
    anomaly_count: int
    anomaly_rate: float
    avg_latency_ms: float
    security_events_total: int


class AuditLogEntry(BaseModel):
    """Serialized security audit log record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    event_type: str
    endpoint: str
    source_ip: str
    http_status: int
    detail: str


class ErrorResponse(BaseModel):
    """Standardized error payload (never leaks stack traces)."""

    error_code: str
    message: str
    request_id: str
