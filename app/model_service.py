"""Singleton model loader and inference wrapper for SentinelML."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Literal

import joblib
import numpy as np

from app.schemas import PredictRequest

logger = logging.getLogger(__name__)


class ModelNotLoadedError(RuntimeError):
    """Raised when inference is requested before a model artifact is loaded."""


class ModelService:
    """Loads the serialized IsolationForest pipeline and executes predictions."""

    def __init__(self) -> None:
        self._pipeline: Any | None = None
        self._metadata: dict[str, Any] = {}
        self._loaded: bool = False

    @property
    def is_loaded(self) -> bool:
        return self._loaded and self._pipeline is not None

    @property
    def model_version(self) -> str | None:
        if not self.is_loaded:
            return None
        return str(self._metadata.get("model_version", "unknown"))

    def load(self, model_path: str | Path, meta_path: str | Path) -> bool:
        """Load the model artifact and metadata from disk."""
        m_path = Path(model_path)
        meta_file = Path(meta_path)

        if not m_path.is_file():
            logger.warning("Model artifact not found at %s", m_path)
            self._pipeline = None
            self._metadata = {}
            self._loaded = False
            return False

        try:
            self._pipeline = joblib.load(m_path)
            if meta_file.is_file():
                self._metadata = json.loads(meta_file.read_text(encoding="utf-8"))
            else:
                self._metadata = {"model_version": "v1"}
            self._loaded = True
            logger.info(
                "Loaded model artifact %s (version=%s)", m_path, self.model_version
            )
            return True
        except Exception:
            logger.exception("Failed to load model artifact from %s", m_path)
            self._pipeline = None
            self._metadata = {}
            self._loaded = False
            return False

    def predict(
        self, payload: PredictRequest
    ) -> tuple[Literal["normal", "anomaly"], float, float]:
        """Run inference and return (label, anomaly_score, latency_ms)."""
        if not self.is_loaded or self._pipeline is None:
            raise ModelNotLoadedError("Model artifact is not loaded.")

        features = np.array(
            [
                [
                    payload.request_rate_per_min,
                    float(payload.payload_bytes),
                    payload.error_rate,
                    payload.session_duration_sec,
                ]
            ],
            dtype=float,
        )

        start = time.perf_counter()
        raw_pred = int(self._pipeline.predict(features)[0])
        raw_score = float(self._pipeline.decision_function(features)[0])
        latency_ms = (time.perf_counter() - start) * 1000.0

        label: Literal["normal", "anomaly"] = "normal" if raw_pred == 1 else "anomaly"
        return label, round(raw_score, 4), round(latency_ms, 2)


model_service = ModelService()
