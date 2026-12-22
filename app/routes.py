"""API route handlers for SentinelML."""

from __future__ import annotations

import json
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.database import check_db_connection, get_db
from app.db_models import InferenceLog, SecurityAuditLog
from app.model_service import ModelNotLoadedError, model_service
from app.schemas import (
    AuditLogEntry,
    HealthResponse,
    MetricsResponse,
    PredictRequest,
    PredictResponse,
)
from app.security import enforce_rate_limit, require_api_key

router = APIRouter()
DbSession = Annotated[Session, Depends(get_db)]
ProtectedDependencies = [Depends(require_api_key), Depends(enforce_rate_limit)]


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(db: DbSession) -> HealthResponse | JSONResponse:
    """Return service, model, and database health status."""
    db_ok = check_db_connection(db)
    model_ok = model_service.is_loaded

    payload = HealthResponse(
        status="ok" if (db_ok and model_ok) else "degraded",
        model_loaded=model_ok,
        model_version=model_service.model_version,
        database="connected" if db_ok else "disconnected",
    )

    if not (db_ok and model_ok):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
    return payload


@router.post(
    "/predict",
    response_model=PredictResponse,
    tags=["Inference"],
    dependencies=ProtectedDependencies,
)
def predict(
    payload: PredictRequest,
    request: Request,
    db: DbSession,
) -> PredictResponse:
    """Classify a traffic feature vector as normal or anomaly and persist telemetry."""
    if not model_service.is_loaded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error_code": "MODEL_NOT_READY",
                "message": "Model artifact is not loaded. Service is degraded.",
            },
        )

    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    client_id = getattr(request.state, "client_id", "local-dev")

    try:
        label, score, latency_ms = model_service.predict(payload)
    except ModelNotLoadedError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error_code": "MODEL_NOT_READY",
                "message": "Model artifact is not loaded. Service is degraded.",
            },
        ) from exc

    model_version = model_service.model_version or "v1"

    log_entry = InferenceLog(
        request_id=request_id,
        client_id=client_id,
        model_version=model_version,
        input_summary=json.dumps(payload.model_dump()),
        prediction=label,
        anomaly_score=score,
        latency_ms=latency_ms,
    )
    db.add(log_entry)
    db.commit()

    return PredictResponse(
        request_id=request_id,
        prediction=label,
        anomaly_score=score,
        model_version=model_version,
        latency_ms=latency_ms,
    )


@router.get(
    "/metrics",
    response_model=MetricsResponse,
    tags=["Observability"],
    dependencies=ProtectedDependencies,
)
def get_metrics(db: DbSession) -> MetricsResponse:
    """Aggregate inference counts, anomaly rate, average latency, and security alerts."""
    stats_stmt = select(
        func.count(InferenceLog.id).label("total_predictions"),
        func.coalesce(
            func.sum(case((InferenceLog.prediction == "anomaly", 1), else_=0)), 0
        ).label("anomaly_count"),
        func.coalesce(func.avg(InferenceLog.latency_ms), 0.0).label("avg_latency_ms"),
    )
    stats_row = db.execute(stats_stmt).one()

    total_predictions = int(stats_row.total_predictions or 0)
    anomaly_count = int(stats_row.anomaly_count or 0)
    avg_latency_ms = round(float(stats_row.avg_latency_ms or 0.0), 2)
    anomaly_rate = (
        round(anomaly_count / total_predictions, 4) if total_predictions > 0 else 0.0
    )

    security_events_total = int(
        db.execute(select(func.count(SecurityAuditLog.id))).scalar_one() or 0
    )

    return MetricsResponse(
        total_predictions=total_predictions,
        anomaly_count=anomaly_count,
        anomaly_rate=anomaly_rate,
        avg_latency_ms=avg_latency_ms,
        security_events_total=security_events_total,
    )


@router.get(
    "/audit/recent",
    response_model=list[AuditLogEntry],
    tags=["Security"],
    dependencies=ProtectedDependencies,
)
def get_recent_audit_logs(
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> list[AuditLogEntry]:
    """Return the most recent security audit log entries."""
    stmt = (
        select(SecurityAuditLog)
        .order_by(SecurityAuditLog.created_at.desc(), SecurityAuditLog.id.desc())
        .limit(limit)
    )
    rows = db.execute(stmt).scalars().all()
    return [AuditLogEntry.model_validate(row) for row in rows]
