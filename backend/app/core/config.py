"""Application configuration.

All settings are environment driven.  Development defaults are safe for a
local machine (SQLite, local filesystem storage) and never require a paid
service or an API key.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(BASE_DIR / ".env", BASE_DIR.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- core -------------------------------------------------------------
    app_name: str = "CRA Compass"
    environment: str = Field(default="development", pattern="^(development|test|production)$")
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # --- security ---------------------------------------------------------
    secret_key: str = "dev-only-insecure-secret-change-me-in-production"
    access_token_ttl_minutes: int = 60
    session_ttl_hours: int = 12
    cookie_name: str = "cra_session"
    csrf_cookie_name: str = "cra_csrf"
    cookie_secure: bool = False
    cookie_domain: str | None = None
    password_min_length: int = 10
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    allow_registration: bool = True

    # --- database ---------------------------------------------------------
    database_url: str = f"sqlite:///{BASE_DIR / 'cra_compass.db'}"
    db_echo: bool = False

    # --- storage ----------------------------------------------------------
    storage_dir: Path = BASE_DIR / "storage"
    max_upload_mb: int = 25
    max_sbom_components: int = 50_000

    # --- network / external sources --------------------------------------
    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]
    http_timeout_seconds: float = 12.0
    http_max_retries: int = 2
    http_rate_limit_per_second: float = 2.0
    offline_mode: bool = False
    vulnerability_cache_ttl_hours: int = 24

    osv_api_url: str = "https://api.osv.dev/v1"
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    nvd_api_key: str | None = None  # optional, public access works without it

    # --- tooling ----------------------------------------------------------
    syft_binary: str = "syft"
    cdxgen_binary: str = "cdxgen"
    tool_timeout_seconds: int = 300
    workspace_dir: Path = BASE_DIR / "workspace"

    # --- rate limiting ----------------------------------------------------
    rate_limit_enabled: bool = True
    rate_limit_requests: int = 240
    rate_limit_window_seconds: int = 60
    auth_rate_limit_requests: int = 20

    # --- optional infrastructure -----------------------------------------
    redis_url: str | None = None
    celery_broker_url: str | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "no-reply@cra-compass.local"
    email_enabled: bool = False

    # --- continuous monitoring -------------------------------------------
    scheduler_enabled: bool = False
    scheduler_interval_minutes: int = 360
    scheduler_startup_delay_seconds: int = 30
    scheduler_batch_products: int = 5
    sync_query_nvd: bool = True
    source_health_stale_hours: int = 48
    endoflife_lookup_enabled: bool = True
    semgrep_config: str | None = None

    # --- contextual risk --------------------------------------------------
    # JSON objects, e.g. RISK_WEIGHTS='{"kev": 30}' overrides a single weight.
    risk_weights: str | None = None
    risk_thresholds: str | None = None

    # --- optional local AI (never required) -------------------------------
    ollama_enabled: bool = False
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    def validate_production(self) -> None:
        """Fail fast on insecure production configuration."""
        if not self.is_production:
            return
        problems: list[str] = []
        if self.secret_key.startswith("dev-only") or len(self.secret_key) < 32:
            problems.append("SECRET_KEY must be a unique value of at least 32 characters")
        if self.is_sqlite:
            problems.append("DATABASE_URL must point at PostgreSQL in production")
        if not self.cookie_secure:
            problems.append("COOKIE_SECURE must be true in production")
        if "*" in self.cors_origins:
            problems.append("CORS_ORIGINS must not contain '*' in production")
        if problems:
            raise RuntimeError("Insecure production configuration: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if settings.environment == "production":
        settings.validate_production()
    for directory in (settings.storage_dir, settings.workspace_dir):
        directory.mkdir(parents=True, exist_ok=True)
    return settings


settings = get_settings()
