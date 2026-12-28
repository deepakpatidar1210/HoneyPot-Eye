"""Environment-driven configuration for the SentinelNet v2 Core API."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

API_DIR = Path(__file__).resolve().parent
REPO_ROOT = API_DIR.parent.parent
DEFAULT_RULES_DIR = REPO_ROOT / "rules"
DEFAULT_DATA_DIR = REPO_ROOT / "data"


@dataclass(frozen=True)
class APIConfig:
    host: str = field(default_factory=lambda: os.getenv("API_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("PORT", os.getenv("API_PORT", "8000"))))
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", f"sqlite:///{DEFAULT_DATA_DIR / 'sentinelnet_v2.db'}")
    )
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", ""))
    jwt_secret: str = field(
        default_factory=lambda: os.getenv("JWT_SECRET", "dev-change-me-sentinelnet-v2-secret-key-32b")
    )
    sensor_api_key: str = field(default_factory=lambda: os.getenv("SENSOR_API_KEY", "dev-sensor-key-change-me"))
    alert_webhook_url: str = field(default_factory=lambda: os.getenv("ALERT_WEBHOOK_URL", ""))
    rules_dir: Path = field(default_factory=lambda: Path(os.getenv("RULES_DIR", str(DEFAULT_RULES_DIR))))
    cors_origins: str = field(default_factory=lambda: os.getenv("CORS_ORIGINS", "*"))
    seed_demo_if_empty: bool = field(
        default_factory=lambda: os.getenv("SEED_DEMO_IF_EMPTY", "true").lower() == "true"
    )
