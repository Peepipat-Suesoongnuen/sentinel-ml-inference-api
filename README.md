# SentinelML — Secure ML Inference API with DevSecOps CI/CD Pipeline

[![DevSecOps CI Pipeline](https://github.com/Peepipat-Suesoongnuen/sentinel-ml-inference-api/actions/workflows/ci.yml/badge.svg)](https://github.com/Peepipat-Suesoongnuen/sentinel-ml-inference-api/actions/workflows/ci.yml)
![Python 3.13](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688?logo=fastapi&logoColor=white)
![Docker Non-Root](https://img.shields.io/badge/Docker-Non--Root%20(appuser)-2496ED?logo=docker&logoColor=white)

**SentinelML** (`sentinel-ml-inference-api`) is a production-style anomaly detection REST API combining **Backend Engineering**, **Cybersecurity (DevSecOps)**, and **MLOps** practices. It serves a versioned `scikit-learn` (`StandardScaler + IsolationForest`) pipeline via FastAPI, persists inference telemetry and redacted security audit logs in SQLite, runs as a non-root Docker container, and enforces **5 automated DevSecOps CI Quality Gates** on every Pull Request.

---

## Architecture

```mermaid
flowchart LR
    TRAIN["ml/train.py<br/>(Reproducible Training)"] -.->|"joblib + JSON"| ART["ml/artifacts/<br/>model_v1.joblib + model_meta.json"]
    ART -->|"Loaded once at lifespan"| API

    CLIENT["Client / Swagger UI"] -->|"HTTP Request"| MW["Middleware<br/>(X-Request-ID + Security Headers)"]
    MW --> AUTH{"X-API-Key Auth<br/>(hmac.compare_digest)"}
    AUTH -->|"401 / 403"| AUDIT[("SQLite<br/>security_audit_logs")]
    AUTH -->|"Valid"| RL{"Sliding-Window<br/>Rate Limiter"}
    RL -->|"429 + Retry-After"| AUDIT
    RL -->|"Allowed"| VAL{"Pydantic v2<br/>Schema Validation"}
    VAL -->|"422"| AUDIT
    VAL -->|"Valid"| API["ModelService.predict()<br/>(IsolationForest)"]
    API --> INF[("SQLite<br/>inference_logs")]
```

---

## Quick Start (3 Commands with Docker)

```bash
git clone https://github.com/Peepipat-Suesoongnuen/sentinel-ml-inference-api.git && cd sentinel-ml-inference-api
docker build -t sentinel-ml .
docker run -d --name sentinel-ml -p 8000:8000 -e SENTINEL_API_KEY="change-me-local-key" sentinel-ml
```

Open interactive Swagger UI at **`http://localhost:8000/docs`**, or verify non-root execution:

```bash
docker exec sentinel-ml whoami
# Output: appuser
```

<details>
<summary>Run Locally Without Docker (Python 3.11+)</summary>

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
python ml/train.py
# Set SENTINEL_API_KEY in environment or .env (see .env.example)
uvicorn app.main:app --reload
```
</details>

---

## API Endpoints & Demo Outputs

Every response includes `X-Request-ID`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store`.

| Method | Path | Auth | Purpose |
| :--- | :--- | :---: | :--- |
| `GET` | `/health` | No | Service, model artifact, and SQLite health (`200` / `503 degraded`) |
| `POST` | `/predict` | `X-API-Key` | Predict `normal` / `anomaly` + persist to `inference_logs` |
| `GET` | `/metrics` | `X-API-Key` | Aggregated prediction counts, anomaly rate, avg latency, security alerts |
| `GET` | `/audit/recent` | `X-API-Key` | Recent redacted `security_audit_logs` (`limit=1..100`) |

### 1. Health Check (`GET /health`)
```bash
curl -s http://localhost:8000/health
```
```json
{"status":"ok","model_loaded":true,"model_version":"v1","database":"connected"}
```

### 2. Inference — Normal vs. Anomaly (`POST /predict`)
```bash
# Normal traffic sample
curl -s -X POST http://localhost:8000/predict \
  -H "X-API-Key: change-me-local-key" \
  -H "Content-Type: application/json" \
  -d '{"request_rate_per_min":42.5,"payload_bytes":1280,"error_rate":0.02,"session_duration_sec":185.0}'
```
```json
{"request_id":"c76ff517-0b2c-49ca-9810-2045ce1574ba","prediction":"normal","anomaly_score":0.2299,"model_version":"v1","latency_ms":12.4}
```

```bash
# Anomalous traffic sample (high burst rate + large payload + high error rate)
curl -s -X POST http://localhost:8000/predict \
  -H "X-API-Key: change-me-local-key" \
  -H "Content-Type: application/json" \
  -d '{"request_rate_per_min":650.0,"payload_bytes":2500000,"error_rate":0.75,"session_duration_sec":2.0}'
```
```json
{"request_id":"4b598a77-f944-4bde-a3d8-64a984c1daf2","prediction":"anomaly","anomaly_score":-0.1029,"model_version":"v1","latency_ms":9.49}
```

### 3. Telemetry Metrics (`GET /metrics`)
```bash
curl -s http://localhost:8000/metrics -H "X-API-Key: change-me-local-key"
```
```json
{"total_predictions":2,"anomaly_count":1,"anomaly_rate":0.5,"avg_latency_ms":10.95,"security_events_total":1}
```

### 4. Security Controls & Audit Trail (`401` / `403` / `429` → `GET /audit/recent`)
```bash
# Missing key -> 401 AUTH_MISSING (logged to security_audit_logs)
curl -i -X POST http://localhost:8000/predict -H "Content-Type: application/json" \
  -d '{"request_rate_per_min":42.5,"payload_bytes":1280,"error_rate":0.02,"session_duration_sec":185.0}'

# Inspect redacted audit trail (raw API keys are NEVER logged)
curl -s "http://localhost:8000/audit/recent?limit=5" -H "X-API-Key: change-me-local-key"
```

---

## DevSecOps Security Controls & 5 CI Quality Gates

All changes follow **GitHub Flow** (`feature/*` → Pull Request → `main`) with **Branch Protection** requiring all status checks to pass before merging (even for repository admins):

| Gate | Tool | Purpose | Failure Policy |
| :--- | :--- | :--- | :--- |
| **Gate 1** | `Ruff` | Static linting & code quality | Fail on any lint error |
| **Gate 2** | `pytest` | 12 isolated functional & security tests (`401/403/422/429`, redaction, headers) | Fail on any test failure |
| **Gate 3** | `Bandit` | SAST (`bandit -r app ml -ll`) | Fail on `MEDIUM` or `HIGH` |
| **Gate 4** | `pip-audit` | Dependency vulnerability scan (SCA) | Fail on known CVEs in `requirements.txt` |
| **Gate 5** | `Docker` + `Trivy` | Image build, `whoami == appuser` check, container CVE scan | Fail on `CRITICAL` vulnerabilities |

### Additional Security Highlights
- **Timing-Attack Resistance:** API keys are verified with `hmac.compare_digest()`.
- **Zero Secret Persistence:** `inference_logs.client_id` stores only a truncated SHA-256 digest (`client-<hash>`); failed auth events in `security_audit_logs` are always redacted.
- **Non-Root Container & Healthcheck:** Runs as dedicated `appuser` with a built-in Python `HEALTHCHECK` probing `/health` (no `curl` installed in the image).

---

## Visual Evidence

### Swagger UI (`/docs`)
![Swagger UI](docs/images/swagger-ui.png)

### GitHub Actions — 5-Gate DevSecOps CI Pipeline
![GitHub Actions Runs](docs/images/github-actions-runs.png)

### Negative Test — CI Automatically Blocks Secret-Leak Regression (PR #8)
Intentionally leaking a raw `X-API-Key` into `security_audit_logs` caused Gate 2 (`test_invalid_api_key_returns_403_and_redacts_secret`) to fail, skipped Gate 5, and blocked merging via Branch Protection:

![Negative CI Test PR #8](docs/images/pr8-negative-ci-failed.png)

---

## Specification & Project Planning
- Full system design & milestones: [SPEC.md](SPEC.md)
- Kanban Roadmap: [SentinelML Kanban Board](https://github.com/users/Peepipat-Suesoongnuen/projects/10)
