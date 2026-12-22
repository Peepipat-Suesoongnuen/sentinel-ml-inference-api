"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for SentinelML."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SentinelML"
    app_env: str = "development"
    database_url: str = "sqlite:///./data/sentinel.db"
    model_path: str = "ml/artifacts/model_v1.joblib"
    model_meta_path: str = "ml/artifacts/model_meta.json"

    # Security settings (enforced in Milestone 2)
    sentinel_api_key: str = ""
    rate_limit_requests: int = 10
    rate_limit_window_seconds: int = 60


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
