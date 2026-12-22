"""
Vulnivity application configuration.
All settings are loaded from environment variables or a .env file.
"""

import secrets
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent

_PLACEHOLDER_SECRETS = frozenset({
    "",
    "dev-secret-key-change-in-production",
    "change-this-to-a-long-random-secret-key",
})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Application
    app_name: str = "Vulnivity"
    app_host: str = "::1"
    app_port: int = 8000
    frontend_port: int = 5173
    debug: bool = False
    secret_key: str = ""
    _ephemeral_secret: bool = PrivateAttr(default=False)

    @field_validator("secret_key")
    @classmethod
    def private_signing_key(cls, value: str) -> str:
        if value.strip() in _PLACEHOLDER_SECRETS:
            return secrets.token_urlsafe(48)
        return value

    @model_validator(mode="wrap")
    @classmethod
    def _track_ephemeral_secret(cls, values: Any, handler: Any) -> Self:
        raw = str(values.get("secret_key") or "").strip() if isinstance(values, dict) else ""
        instance = handler(values)
        if raw in _PLACEHOLDER_SECRETS:
            instance._ephemeral_secret = True
        return instance

    # Database
    database_url: str = f"sqlite+aiosqlite:///{BASE_DIR}/data/database/vulnivity.db"

    # Data directories
    data_dir: Path = BASE_DIR / "data"
    evidence_dir: Path = BASE_DIR / "data" / "evidence"
    reports_dir: Path = BASE_DIR / "data" / "reports"
    logs_dir: Path = BASE_DIR / "data" / "logs"
    temp_dir: Path = BASE_DIR / "data" / "temporary"

    # CORS
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # Scan defaults
    default_scan_profile: Literal["passive", "standard", "comprehensive"] = "passive"
    max_concurrent_jobs: int = 2
    max_scan_duration_seconds: int = 0
    request_rate_limit: int = 10
    max_crawl_depth: int = 3
    max_discovered_urls: int = 500
    max_response_size_kb: int = 5120

    # Tool paths (empty string = find in PATH; absolute path overrides PATH lookup)
    subfinder_executable: str = ""
    httpx_executable: str = ""
    katana_executable: str = ""
    nuclei_executable: str = ""
    nmap_executable: str = ""
    zap_executable: str = ""
    testssl_executable: str = ""

    # Absolute fallback paths — used when the tool is not on PATH
    SUBFINDER_PATH: str = ""  # Set in .env if not in PATH
    HTTPX_PATH: str = ""  # Set in .env if not in PATH
    NMAP_PATH: str = ""  # Set in .env if not in PATH
    KATANA_PATH: str = ""  # Set in .env if not in PATH
    NUCLEI_PATH: str = ""  # Set in .env if not in PATH
    ZAP_PATH: str = ""  # Set in .env if not in PATH

    # ZAP daemon settings
    ZAP_API_KEY: str = ""
    ZAP_PORT: int = 8090

    # CVE intelligence
    nvd_api_key: str = ""
    cisa_kev_auto_update: bool = False
    cve_cache_ttl_hours: int = 24

    # Logging
    log_level: str = "INFO"
    log_max_bytes: int = 10_485_760
    log_backup_count: int = 5

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | list) -> list[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    def ensure_directories(self) -> None:
        """Create required data directories if they do not exist."""
        for directory in [
            self.data_dir,
            self.evidence_dir,
            self.reports_dir,
            self.logs_dir,
            self.temp_dir,
            self.data_dir / "database",
        ]:
            directory.mkdir(parents=True, exist_ok=True)


settings = Settings()
