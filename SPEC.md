# Project Specification: SentinelML — Secure ML Inference API with DevSecOps CI/CD Pipeline

## 1. Project Name

**SentinelML** (`sentinel-ml-inference-api`)

*Secure Anomaly Detection Inference API with Persistent Audit Logging & Automated DevSecOps CI/CD Pipeline*

## 2. Prior Art Research & Build-Upon Strategy

จากการสำรวจโปรเจกต์ Open-Source บน GitHub พบว่ามีโปรเจกต์ที่ใกล้เคียงอยู่ 3 กลุ่มหลัก แต่ละกลุ่มยังขาดบางองค์ประกอบเมื่อเทียบกับโจทย์ **Backend + Cybersecurity + MLOps** แบบครบวงจร:

| โปรเจกต์อ้างอิง (GitHub) | สิ่งที่มีอยู่แล้ว (จุดแข็ง) | ช่องว่างที่ยังขาด (Gaps) | แนวทาง Extend / Build Upon ของ SentinelML |
| ----- | ----- | ----- | ----- |
| [Shivkanya-04/Secure-Log-Anomaly-Detection-API](https://github.com/Shivkanya-04/Secure-Log-Anomaly-Detection-API) | FastAPI, JWT/Auth, Rate Limiting, Input Validation, Docker, และ GitHub Actions DevSecOps (Bandit, pip-audit, Trivy fail on CRITICAL) | ใช้แค่ Rule-based + Shannon entropy (ไม่ใช่โมเดล ML จริง), ไม่มีฐานข้อมูลเก็บ Audit/Inference Log และไม่มี Model Artifact Lifecycle | **นำโครงสร้าง DevSecOps Pipeline + Security Controls มาต่อยอด** และแทนที่ Rule-based ด้วยโมเดล ML จริง (`Isolation Forest`) พร้อมระบบ Model Versioning |
| [anantha037/anomaly-detection-system](https://github.com/anantha037/anomaly-detection-system) | สถาปัตยกรรม FastAPI สำหรับ Anomaly Detection (`/health`, `/predict`, `/metrics`), Structured Logging, Ruff, pytest, Docker | ใช้ PyTorch LSTM + MLflow + Dash (หนักเกินไปสำหรับ Mini-project 7 วัน) และไม่มี Auth, Rate Limit หรือ Security Scan ใน CI | **นำโครงสร้าง Endpoint (`/health`, `/predict`, `/metrics`) และมาตรฐาน Linting/Testing มาใช้** แต่ลดความซับซ้อนของโมเดลให้เบาและเสถียรด้วย `scikit-learn` |
| [ns-niam/ML-Batch-Pipeline](https://github.com/ns-niam/ML-Batch-Pipeline) | FastAPI Serving + การเก็บผลทำนายลงฐานข้อมูล + Docker + GitHub Actions | ไม่มี Authentication, Rate Limiting, Security Audit Log หรือ SAST/Container Scanning | **นำแนวคิด Database-backed Prediction Persistence มาขยาย** เป็นตาราง `inference_logs` และ `security_audit_logs` พร้อมนโยบาย Redaction |

**สรุปจุดแตกต่างของ SentinelML:**

ไม่พัฒนาซ้ำจากศูนย์ แต่ผสานจุดแข็งของ **DevSecOps FastAPI Security** เข้ากับ **MLOps Model Serving + Database Audit Trail** ในสโคปขนาดเล็กที่ทำเสร็จจริงและทดสอบได้ครบภายใน 7 วัน

## 3. Overview & Goal

### Overview

**SentinelML** คือระบบ RESTful API สำหรับตรวจจับข้อมูลผิดปกติ (Anomaly Detection) เช่น ทราฟฟิกเครือข่ายหรือธุรกรรมที่มีพฤติกรรมผิดปกติ โดยใช้โมเดล Machine Learning (`Isolation Forest`) ที่เทรนแยกไว้เป็น Artifact และเสิร์ฟผ่าน FastAPI พร้อมระบบยืนยันตัวตน, จำกัดอัตราการเรียกใช้งาน (Rate Limiting), บันทึกประวัติการทำนายและเหตุการณ์ด้านความปลอดภัยลงฐานข้อมูล SQLite และมี DevSecOps CI/CD Pipeline ตรวจสอบอัตโนมัติทุกครั้งที่มีการ Push หรือเปิด Pull Request

### Goals

1. **Backend Engineering:** สร้าง Production-style REST API ที่มี Schema Validation เข้มงวด, Error Handling เป็นมาตรฐาน, และมี Database Persistence สำหรับ Audit & Metrics

2. **Cybersecurity (DevSecOps):** ป้องกัน API ด้วย API Key Authentication, Rate Limiting, Security Headers, Non-root Docker Container, Secrets Hygiene และ Shift-Left Security Scanning (`Bandit`, `pip-audit`, `Trivy`)

3. **MLOps:** แยกขั้นตอน Training ออกจาก Inference, กำหนด Model Versioning ชัดเจน, เก็บ Latency/Prediction Telemetry และบังคับใช้ CI Quality Gates ก่อน Merge ทุกครั้ง

## 4. Tech Stack & Language Structure

| Layer | Technology / Tool | Version / Notes | หน้าที่หลัก |
| ----- | ----- | ----- | ----- |
| Language | Python | `3.11+` | ภาษาหลักของระบบ API, ML และ Test |
| Web Framework | FastAPI + Uvicorn | FastAPI `0.115+` | REST API, OpenAPI/Swagger UI อัตโนมัติ, ASGI server |
| Validation | Pydantic v2 | `2.x` | ตรวจสอบ Type และขอบเขตของ Request/Response |
| Machine Learning | scikit-learn + joblib + NumPy | `1.5+` | เทรนและโหลดโมเดล `IsolationForest` |
| Database | SQLite + SQLAlchemy | SQLite3 / SQLAlchemy `2.x` | เก็บ Inference Logs และ Security Audit Logs (ไฟล์เดียว ไม่ต้องลง DB server แยก) |
| Testing & Lint | pytest, httpx, Ruff | Latest stable | Unit/Integration/Security tests และ Code linting |
| Security Scanning | Bandit, pip-audit, Trivy | CI-integrated | SAST (โค้ด), SCA (ไลบรารี), และ Container Image Scan |
| Container & CI/CD | Docker, GitHub Actions | Non-root `python:3.11-slim` | Containerization และ Automated CI Quality Gates |

## 5. Directory Structure

```
sentinel-ml-inference-api/
├── .github/
│   └── workflows/
│       └── ci.yml                 # CI Pipeline: Lint -> Test -> Bandit -> pip-audit -> Docker -> Trivy
├── app/
│   ├── __init__.py
│   ├── main.py                    # FastAPI app, lifespan (load model & init DB), exception handlers
│   ├── config.py                  # Settings loaded from Environment Variables (API_KEY, RATE_LIMIT, DB_URL)
│   ├── database.py                # SQLAlchemy engine, session factory, Base model
│   ├── db_models.py               # ORM models: InferenceLog, SecurityAuditLog
│   ├── schemas.py                 # Pydantic request/response & standard error schemas
│   ├── security.py                # API Key validation (constant-time compare), Rate Limiter, Security Headers
│   ├── model_service.py           # Singleton loader for model artifact & predict() wrapper
│   └── routes.py                  # Route handlers (/health, /predict, /metrics, /audit/recent)
├── ml/
│   ├── train.py                   # Reproducible training script (synthetic/public anomaly dataset)
│   └── artifacts/
│       ├── model_v1.joblib        # Serialized IsolationForest + StandardScaler pipeline
│       └── model_meta.json        # Model version, trained_at, feature_names, threshold
├── tests/
│   ├── __init__.py
│   ├── conftest.py                # TestClient fixture, isolated test SQLite DB, env overrides
│   ├── test_api.py                # /health, /predict normal & anomaly, /metrics, schema validation (422)
│   └── test_security.py           # Missing/invalid API key (401/403), rate limit (429), security headers
├── .dockerignore                  # Exclude .git, .env, tests, __pycache__, *.db
├── .env.example                   # Template environment variables (NO real secrets)
├── .gitignore
├── Dockerfile                     # Multi-stage or slim build running as non-root user (appuser)
├── requirements.txt               # Pinned runtime dependencies
├── requirements-dev.txt           # pytest, httpx, ruff, bandit, pip-audit
├── SPEC.md                        # System specification document
└── README.md                      # Architecture, setup, demo curl outputs, CI badges
```

## 6. Database Schema (SQLite)

ใช้ฐานข้อมูล SQLite (`data/sentinel.db`) ผ่าน SQLAlchemy ORM เพื่อความเบาและรันซ้ำได้ทันทีโดยไม่ต้องตั้งค่า Database Server แยก ประกอบด้วย 2 ตารางหลัก:

### Table 1: `inference_logs`

บันทึกประวัติการทำนายทุกครั้งที่ผ่านการตรวจสอบสิทธิ์ เพื่อใช้คำนวณ `/metrics` และตรวจจับพฤติกรรมผิดปกติย้อนหลัง

| Column | Type | Constraints | Description |
| ----- | ----- | ----- | ----- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | รหัสอ้างอิงรายการ |
| `request_id` | `TEXT` | `NOT NULL, UNIQUE, INDEX` | UUIDv4 ประจำแต่ละ Request |
| `created_at` | `DATETIME` | `NOT NULL, DEFAULT CURRENT_TIMESTAMP, INDEX` | เวลา UTC ที่ประมวลผล |
| `client_id` | `TEXT` | `NOT NULL` | ชื่อ/แฮชของ Client (ห้ามเก็บ API Key ดิบ) |
| `model_version` | `TEXT` | `NOT NULL` | เวอร์ชันโมเดลที่ใช้ เช่น `v1` |
| `input_summary` | `TEXT` | `NOT NULL` | JSON สรุปค่า Feature (ห้ามเก็บ PII) |
| `prediction` | `TEXT` | `NOT NULL` | ผลทำนาย: `normal` หรือ `anomaly` |
| `anomaly_score` | `REAL` | `NOT NULL` | คะแนนจากโมเดล (decision function) |
| `latency_ms` | `REAL` | `NOT NULL` | เวลาประมวลผล Inference (มิลลิวินาที) |

### Table 2: `security_audit_logs`

บันทึกเหตุการณ์ด้านความปลอดภัย (Auth failures, Rate limit hits, Validation errors) เพื่อใช้ทำ Security Monitoring

| Column | Type | Constraints | Description |
| ----- | ----- | ----- | ----- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | รหัสอ้างอิงรายการ |
| `created_at` | `DATETIME` | `NOT NULL, DEFAULT CURRENT_TIMESTAMP, INDEX` | เวลา UTC ที่เกิดเหตุการณ์ |
| `event_type` | `TEXT` | `NOT NULL, INDEX` | เช่น `AUTH_MISSING`, `AUTH_INVALID`, `RATE_LIMITED`, `VALIDATION_ERROR` |
| `endpoint` | `TEXT` | `NOT NULL` | Path ที่ถูกเรียก เช่น `/predict` |
| `source_ip` | `TEXT` | `NOT NULL` | IP ของผู้เรียก |
| `http_status` | `INTEGER` | `NOT NULL` | รหัส HTTP ที่ตอบกลับ (`401`, `403`, `422`, `429`) |
| `detail` | `TEXT` | `NOT NULL` | คำอธิบายสั้น (Redacted — ห้ามมี API Key หรือ Secret) |

## 7. API Endpoints Specification

ทุก Response ต้องแนบ Security Headers พื้นฐาน (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`) และ Header `X-Request-ID`

| Method | Path | Auth Required | Purpose | Success Code |
| ----- | ----- | ----- | ----- | ----- |
| `GET` | `/health` | No | ตรวจสอบสถานะ API, โมเดลที่โหลด และ DB connection | `200 OK` |
| `POST` | `/predict` | Yes (`X-API-Key`) | รับ Feature JSON เพื่อทำนาย `normal` / `anomaly` พร้อมบันทึกลง DB | `200 OK` |
| `GET` | `/metrics` | Yes (`X-API-Key`) | สรุปสถิติระบบ (total requests, anomaly rate, avg latency, security alerts) | `200 OK` |
| `GET` | `/audit/recent` | Yes (`X-API-Key`) | ดึง Security Audit Logs ล่าสุด (default `limit=20`, max `100`) | `200 OK` |

### Endpoint Details

#### 1. `GET /health`

* **Response (`200 OK`):**

```json
{
  "status": "ok",
  "model_loaded": true,
  "model_version": "v1",
  "database": "connected"
}
```

*(หากโมเดลโหลดไม่สำเร็จ คืน `503 Service Unavailable`)*

#### 2. `POST /predict`

* **Headers:** `X-API-Key: <valid-api-key>`, `Content-Type: application/json`

* **Request Body (ตัวอย่างโจทย์ Transaction / Network Traffic Anomaly):**

```json
{
  "request_rate_per_min": 42.5,
  "payload_bytes": 1280,
  "error_rate": 0.02,
  "session_duration_sec": 185.0
}
```

* **Validation Rules:** `request_rate_per_min >= 0`, `0 <= payload_bytes <= 10_000_000`, `0.0 <= error_rate <= 1.0`, `session_duration_sec >= 0`

* **Response (`200 OK`):**

```json
{
  "request_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "prediction": "normal",
  "anomaly_score": 0.1425,
  "model_version": "v1",
  "latency_ms": 3.82
}
```

#### 3. `GET /metrics`

* **Headers:** `X-API-Key: <valid-api-key>`

* **Response (`200 OK`):**

```json
{
  "total_predictions": 128,
  "anomaly_count": 7,
  "anomaly_rate": 0.0547,
  "avg_latency_ms": 4.15,
  "security_events_total": 5
}
```

#### 4. `GET /audit/recent?limit=20`

* **Headers:** `X-API-Key: <valid-api-key>`

* **Query Params:** `limit` (`int`, default `20`, range `1–100`)

* **Response (`200 OK`):** รายการ JSON array ของ `security_audit_logs` เรียงจากล่าสุดไปเก่าสุด

## 8. Flow Conditions, Quality Gates & Error Handling

### 8.1 CI/CD & Branch Governance Rules (DevSecOps Gates)

การทำงานใช้ Git Feature Branch workflow (`feature/*` -> Pull Request -> `main`) โดยมีเงื่อนไขบังคับดังนี้:

1. **No Direct Push to `main`:** การเปลี่ยนแปลงทั้งหมดต้องผ่าน Pull Request (ตั้ง Branch Protection Rule บน GitHub)

2. **Mandatory CI Quality Gates (ห้าม Merge หรือ Deploy หากไม่ผ่านทุกด่าน):**

   * **Gate 1 — Code Quality (`Ruff`):** ต้องไม่มี Lint error

   * **Gate 2 — Automated Tests (`pytest`):** ทุกเคสใน `test_api.py` และ `test_security.py` ต้องผ่าน 100%

   * **Gate 3 — SAST (`Bandit`):** ห้ามมีช่องโหว่ระดับ `HIGH` หรือ `MEDIUM` ในโฟลเดอร์ `app/` และ `ml/` (`bandit -r app ml -ll`)

   * **Gate 4 — Dependency Scan (`pip-audit`):** ห้ามมีช่องโหว่ระดับ `CRITICAL` หรือ `HIGH` ในไลบรารีที่ติดตั้ง

   * **Gate 5 — Container Build & Scan (`Docker` + `Trivy`):** ต้อง Build Docker Image ผ่าน และ `Trivy` ต้องไม่พบช่องโหว่ระดับ `CRITICAL` (`--exit-code 1 --severity CRITICAL`)

3. **Secrets & Container Policy:**

   * ห้าม Commit ไฟล์ `.env` หรือ API Key จริงลง Repository (ตรวจสอบด้วย `.gitignore` และใช้ `secrets.*` ใน GitHub Actions)

   * การเปรียบเทียบ API Key ในโค้ดต้องใช้ `hmac.compare_digest()` เพื่อป้องกัน Timing Attack

   * Docker Container ต้องรันด้วย `USER appuser` (non-root) เสมอ

### 8.2 Standard Error Response Format

Error ทุกตัวจากระบบต้องคืน JSON โครงสร้างเดียวกัน และห้ามเปิดเผย Stack Trace หรือข้อมูลระบบภายในให้ Client:

```json
{
  "error_code": "RATE_LIMIT_EXCEEDED",
  "message": "Too many requests. Please try again later.",
  "request_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
}
```

### 8.3 Error Handling Matrix

| HTTP Status | `error_code` | เงื่อนไขที่เกิด Error | Action ของระบบ |
| ----- | ----- | ----- | ----- |
| `400 Bad Request` | `INVALID_REQUEST` | JSON พัง หรือ Query parameter ไม่ถูกต้อง | คืน error message สั้น ๆ + log `VALIDATION_ERROR` |
| `401 Unauthorized` | `AUTH_MISSING` | ไม่ได้ส่ง Header `X-API-Key` | ปฏิเสธ request + บันทึก `security_audit_logs` |
| `403 Forbidden` | `AUTH_INVALID` | ส่ง `X-API-Key` ผิด | ปฏิเสธ request + บันทึก `security_audit_logs` (ห้าม log key ที่ส่งมา) |
| `422 Unprocessable Entity` | `VALIDATION_ERROR` | Field ขาด, ชนิดข้อมูลผิด หรือค่านอกช่วงที่กำหนดใน Pydantic | คืนรายละเอียด field ที่ผิด + log `VALIDATION_ERROR` |
| `429 Too Many Requests` | `RATE_LIMIT_EXCEEDED` | เรียกเกินลิมิต (เช่น `> 10 requests / 60s` ต่อ IP) | คืน `Retry-After` header + บันทึก `security_audit_logs` |
| `500 Internal Server Error` | `INTERNAL_ERROR` | ข้อผิดพลาดที่ไม่คาดคิดในเซิร์ฟเวอร์ | บันทึก stack trace ไว้เฉพาะใน Server log, คืน generic message ให้ client |
| `503 Service Unavailable` | `MODEL_NOT_READY` | ไฟล์โมเดลหายหรือโหลดไม่สำเร็จตอนสตาร์ต | บล็อก `/predict` และแจ้งสถานะ degraded ใน `/health` |

## 9. Milestones & Acceptance Criteria (7-Day Sprint: 22–28 ธ.ค. 2026)

### Milestone 1 (Day 1–2: 22–23 ธ.ค.) — ML Artifact & Core FastAPI + SQLite

* **Scope:** เขียน `ml/train.py` เทรนโมเดล `IsolationForest` + บันทึก `model_v1.joblib` และ `model_meta.json`, สร้าง FastAPI (`app/main.py`, `routes.py`, `schemas.py`, `model_service.py`) และเชื่อม SQLite (`database.py`, `db_models.py`)

* **Acceptance Criteria (AC):**

  * รัน `python ml/train.py` แล้วได้ไฟล์ `model_v1.joblib` และ `model_meta.json` อย่างสมบูรณ์

  * เปิด `http://localhost:8000/docs` ได้ และยิง `GET /health` คืน `200 OK` (`model_loaded: true`, `database: connected`)

  * ยิง `POST /predict` ด้วยข้อมูลปกติและผิดปกติ คืนค่า `normal` / `anomaly` ถูกต้อง พร้อมบันทึกแถวใหม่ใน `inference_logs`

  * `GET /metrics` แสดงจำนวน prediction และค่าเฉลี่ย latency ตรงกับข้อมูลใน SQLite

### Milestone 2 (Day 3–4: 24–25 ธ.ค.) — Security Controls & Automated Test Suite

* **Scope:** เพิ่ม `app/security.py` (API Key auth ด้วย `hmac.compare_digest`, Rate Limiter, Security Headers, Global Error Handler) และเขียนชุดทดสอบ `tests/test_api.py` + `tests/test_security.py`

* **Acceptance Criteria (AC):**

  * เรียก `/predict` โดยไม่มี Key ได้ `401`, Key ผิดได้ `403`, Input นอกช่วงได้ `422`, ยิงเกินลิมิตได้ `429`

  * เหตุการณ์ `401`, `403`, `429` ถูกบันทึกลงตาราง `security_audit_logs` โดยไม่มี API Key รั่วไหลใน Log หรือ DB

  * รัน `pytest` ผ่าน 100% ทุกเคส (ทั้ง Functional และ Security tests)

  * รัน `ruff check .` และ `bandit -r app ml -ll` ไม่มี error หรือช่องโหว่ระดับ MEDIUM/HIGH

### Milestone 3 (Day 5–6: 26–27 ธ.ค.) — Non-root Docker & DevSecOps CI/CD Pipeline

* **Scope:** เขียน `Dockerfile` (non-root user `appuser`), `.dockerignore`, และ `.github/workflows/ci.yml` (Ruff -> pytest -> Bandit -> pip-audit -> Docker Build -> Trivy Scan) พร้อมตั้ง Branch Protection บน `main`

* **Acceptance Criteria (AC):**

  * `docker build` สำเร็จ และรัน container ตรวจด้วย `docker exec <id> whoami` ได้ผลลัพธ์เป็น `appuser` (ไม่ใช่ `root`)

  * ทดสอบยิง API เข้า Container ที่พอร์ต `8000` ทำงานได้ครบทุก Endpoint

  * เปิด Pull Request บน GitHub แล้ว GitHub Actions รันครบทั้ง 5 Gates และขึ้นสถานะ **Passed (สีเขียว)**

  * ทดสอบจำลองเคสให้ Test หรือ Bandit พัง -> ยืนยันได้ว่า CI แดงและบล็อกการ Merge ได้จริง

### Milestone 4 (Day 7: 28 ธ.ค.) — Documentation, Demo Evidence & CV Integration

* **Scope:** เขียน `README.md` (Architecture Diagram, Quick Start, ตัวอย่าง `curl` ทั้ง 4 เคส, ภาพแคป Swagger UI และ CI Status Badge), ปักหมุด Repo บน GitHub และอัปเดตข้อความลง CV Canva

* **Acceptance Criteria (AC):**

  * คนอื่นสามารถ `git clone` -> `docker build` -> `docker run` ตาม `README.md` แล้วใช้งานได้ในไม่เกิน 3 คำสั่ง

  * ไม่มีไฟล์ `.env` หรือข้อมูลลับหลงเหลือใน Git History

  * อัปเดต Bullet Points ของโปรเจกต์ลงใน CV และเตรียมส่งใบสมัคร AIS The Bloom 2027 ภายในวันที่ 29–30 ธ.ค. 2026
