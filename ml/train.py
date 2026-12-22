"""Reproducible training script for SentinelML IsolationForest anomaly detector."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

MODEL_VERSION = "v1"
RANDOM_STATE = 42
CONTAMINATION = 0.05
FEATURE_NAMES = [
    "request_rate_per_min",
    "payload_bytes",
    "error_rate",
    "session_duration_sec",
]


def generate_synthetic_dataset(
    n_normal: int = 1900,
    n_anomaly: int = 100,
    random_state: int = RANDOM_STATE,
) -> np.ndarray:
    """Generate a reproducible synthetic traffic dataset (normal + anomalous)."""
    rng = np.random.default_rng(random_state)

    normal_rate = np.clip(rng.normal(loc=40.0, scale=15.0, size=n_normal), 1.0, 120.0)
    normal_payload = np.clip(
        rng.normal(loc=1200.0, scale=400.0, size=n_normal), 64.0, 4000.0
    )
    normal_error = np.clip(rng.beta(a=1.5, b=50.0, size=n_normal), 0.0, 0.12)
    normal_duration = np.clip(
        rng.normal(loc=180.0, scale=55.0, size=n_normal), 15.0, 450.0
    )
    normal_data = np.column_stack(
        [normal_rate, normal_payload, normal_error, normal_duration]
    )

    anomaly_rate = rng.uniform(250.0, 1200.0, size=n_anomaly)
    anomaly_payload = rng.uniform(100_000.0, 5_000_000.0, size=n_anomaly)
    anomaly_error = rng.uniform(0.35, 0.98, size=n_anomaly)
    anomaly_duration = rng.uniform(0.1, 8.0, size=n_anomaly)
    anomaly_data = np.column_stack(
        [anomaly_rate, anomaly_payload, anomaly_error, anomaly_duration]
    )

    dataset = np.vstack([normal_data, anomaly_data])
    rng.shuffle(dataset)
    return dataset


def train_and_save_artifacts(artifacts_dir: Path | None = None) -> tuple[Path, Path]:
    """Train the IsolationForest pipeline and persist model + metadata artifacts."""
    output_dir = artifacts_dir or (Path(__file__).resolve().parent / "artifacts")
    output_dir.mkdir(parents=True, exist_ok=True)

    dataset = generate_synthetic_dataset()

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "model",
                IsolationForest(
                    n_estimators=150,
                    contamination=CONTAMINATION,
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )
    pipeline.fit(dataset)

    model_path = output_dir / f"model_{MODEL_VERSION}.joblib"
    meta_path = output_dir / "model_meta.json"

    joblib.dump(pipeline, model_path)

    metadata = {
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(UTC).isoformat(),
        "algorithm": "IsolationForest",
        "feature_names": FEATURE_NAMES,
        "threshold": 0.0,
        "contamination": CONTAMINATION,
        "training_samples": int(dataset.shape[0]),
        "random_state": RANDOM_STATE,
    }
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    # Sanity-check predictions on representative normal and anomalous samples
    normal_sample = np.array([[42.5, 1280.0, 0.02, 185.0]])
    anomaly_sample = np.array([[650.0, 2_500_000.0, 0.75, 2.0]])

    normal_pred = "normal" if pipeline.predict(normal_sample)[0] == 1 else "anomaly"
    normal_score = float(pipeline.decision_function(normal_sample)[0])
    anomaly_pred = "normal" if pipeline.predict(anomaly_sample)[0] == 1 else "anomaly"
    anomaly_score = float(pipeline.decision_function(anomaly_sample)[0])

    print(f"Saved model artifact : {model_path}")
    print(f"Saved model metadata : {meta_path}")
    print(f"Sanity check [normal] : pred={normal_pred}, score={normal_score:.4f}")
    print(f"Sanity check [anomaly]: pred={anomaly_pred}, score={anomaly_score:.4f}")

    return model_path, meta_path


if __name__ == "__main__":
    train_and_save_artifacts()
