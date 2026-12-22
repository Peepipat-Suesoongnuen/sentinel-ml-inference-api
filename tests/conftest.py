"""Shared pytest fixtures with isolated SQLite DB and test security config."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app import database
from app.config import get_settings
from app.database import Base, get_db
from app.main import create_app
from app.security import rate_limiter

TEST_API_KEY = "test-sentinel-api-key-987654321"


@pytest.fixture
def test_db_session_factory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[sessionmaker[Session], None, None]:
    """Create a fresh isolated SQLite database per test."""
    db_file = tmp_path / "test_sentinel.db"
    db_url = f"sqlite:///{db_file}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SENTINEL_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "10")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    get_settings.cache_clear()
    rate_limiter.reset()

    test_engine = create_engine(
        db_url, connect_args={"check_same_thread": False}, future=True
    )
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine
    )

    monkeypatch.setattr(database, "engine", test_engine)
    monkeypatch.setattr(database, "SessionLocal", TestingSessionLocal)

    import app.db_models  # noqa: F401

    Base.metadata.create_all(bind=test_engine)

    yield TestingSessionLocal

    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()
    get_settings.cache_clear()
    rate_limiter.reset()


@pytest.fixture
def client(
    test_db_session_factory: sessionmaker[Session],
) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated SQLite database."""
    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        db = test_db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def auth_headers() -> dict[str, str]:
    """Return valid authentication headers for protected endpoints."""
    return {"X-API-Key": TEST_API_KEY}
