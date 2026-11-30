"""Typed application configuration.

Rules enforced here:

* nothing secret has a usable default -- :meth:`Settings.validate_for_runtime`
  refuses to boot a non-development environment with placeholder keys;
* every knob that affects spend or blast radius (budgets, concurrency,
  intensity caps, SSRF policy) is configuration, not a constant buried in code.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "staging", "production"]

DEV_PLACEHOLDER = "dev-only-insecure-change-me"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        env_prefix="CHIMERA_",
        extra="ignore",
        case_sensitive=False,
    )

    # -- runtime ----------------------------------------------------------- #
    environment: Environment = "development"
    service_name: str = "chimera-api"
    log_level: str = "INFO"
    log_format: Literal["json", "console"] = "json"
    debug_errors: bool = False

    # -- http -------------------------------------------------------------- #
    host: str = "127.0.0.1"
    port: int = 8000
    root_path: str = ""
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])
    trusted_hosts: list[str] = Field(default_factory=lambda: ["*"])
    request_timeout_seconds: float = 30.0
    max_request_bytes: int = 2 * 1024 * 1024

    # -- persistence ------------------------------------------------------- #
    database_url: str = "sqlite+aiosqlite:///./chimera.db"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout: float = 10.0
    db_echo: bool = False

    # Redis is optional: when absent Chimera falls back to an in-process
    # implementation of the same ports. Single-node dev then needs no broker,
    # while multi-node deployments get correct distributed semantics.
    redis_url: str | None = None

    # -- crypto / auth ----------------------------------------------------- #
    secret_key: str = DEV_PLACEHOLDER
    master_encryption_key: str = DEV_PLACEHOLDER
    access_token_ttl_seconds: int = 60 * 30
    refresh_token_ttl_seconds: int = 60 * 60 * 24 * 14
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "chimera"
    bcrypt_rounds: int = 12
    password_min_length: int = 12

    # -- model provider ---------------------------------------------------- #
    llm_provider: Literal["anthropic", "replay", "echo"] = "replay"
    anthropic_api_key: str | None = None
    anthropic_base_url: str | None = None
    model_fast: str = "claude-haiku-4-5-20251001"
    model_balanced: str = "claude-sonnet-5"
    model_deep: str = "claude-opus-5"
    llm_timeout_seconds: float = 60.0
    llm_max_attempts: int = 4
    llm_requests_per_minute: int = 240
    llm_max_concurrency: int = 8
    llm_cache_enabled: bool = True
    replay_cassette_dir: str = "seed/cassettes"
    replay_strict: bool = False

    # -- scanning safety / scope ------------------------------------------- #
    allow_private_target_hosts: bool = False
    target_host_denylist: list[str] = Field(default_factory=list)
    target_host_allowlist: list[str] = Field(default_factory=list)
    target_timeout_seconds: float = 45.0
    target_max_attempts: int = 3
    target_default_rps: float = 2.0
    target_max_rps: float = 20.0
    target_max_response_bytes: int = 256 * 1024

    # -- orchestration ----------------------------------------------------- #
    worker_concurrency: int = 6
    worker_poll_interval_seconds: float = 0.5
    task_lease_seconds: int = 120
    task_heartbeat_seconds: float = 15.0
    task_max_attempts: int = 3
    scan_max_wall_clock_seconds: int = 60 * 60
    scan_max_concurrent_per_org: int = 3

    # -- budgets ----------------------------------------------------------- #
    default_scan_usd_budget: float = 2.50
    org_monthly_usd_budget: float = 250.0
    budget_hard_stop_ratio: float = 1.0
    budget_warn_ratio: float = 0.8

    # -- rate limiting (inbound) ------------------------------------------- #
    api_rate_limit_per_minute: int = 300
    api_burst: int = 60
    auth_rate_limit_per_minute: int = 10

    # -- demo / benchmark --------------------------------------------------- #
    enable_demo_targets: bool = True
    demo_target_base_url: str = "http://127.0.0.1:8000/demo"

    @field_validator(
        "cors_origins",
        "trusted_hosts",
        "target_host_denylist",
        "target_host_allowlist",
        mode="before",
    )
    @classmethod
    def _split_csv(cls, value):
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return []
            if value.startswith("["):
                return value
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper(cls, value):
        return str(value).upper() if value else "INFO"

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalise_db_url(cls, value):
        """Accept a plain libpq URL (e.g. what Neon hands you) and make it async.

        Managed Postgres providers give ``postgres://`` / ``postgresql://`` with
        ``?sslmode=require&channel_binding=require``. SQLAlchemy's async engine
        needs the ``+asyncpg`` driver, and asyncpg does not understand those
        libpq query params -- SSL is applied via connect_args in the engine
        builder instead -- so we rewrite the scheme and strip the params here,
        once, rather than asking the operator to hand-edit the URL.
        """
        if not isinstance(value, str):
            return value
        url = value.strip()
        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://") :]
        elif url.startswith("postgresql://"):
            url = "postgresql+asyncpg://" + url[len("postgresql://") :]
        if url.startswith("postgresql+asyncpg://") and "?" in url:
            base, _, query = url.partition("?")
            kept = [
                part
                for part in query.split("&")
                if part.split("=", 1)[0].lower() not in ("sslmode", "channel_binding", "ssl")
            ]
            url = base + (f"?{'&'.join(kept)}" if kept else "")
        return url

    @model_validator(mode="after")
    def _coherence(self) -> Settings:
        if self.budget_warn_ratio >= self.budget_hard_stop_ratio:
            raise ValueError("budget_warn_ratio must be below budget_hard_stop_ratio")
        if self.target_default_rps > self.target_max_rps:
            raise ValueError("target_default_rps cannot exceed target_max_rps")
        return self

    # ------------------------------------------------------------------ #
    @property
    def is_production(self) -> bool:
        return self.environment in ("production", "staging")

    @property
    def is_test(self) -> bool:
        return self.environment == "test"

    @property
    def uses_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    def validate_for_runtime(self) -> list[str]:
        """Return a list of fatal misconfigurations (empty == safe to boot)."""
        problems: list[str] = []
        if self.is_production:
            if self.secret_key == DEV_PLACEHOLDER or len(self.secret_key) < 32:
                problems.append("CHIMERA_SECRET_KEY must be >=32 random bytes in production")
            if self.master_encryption_key == DEV_PLACEHOLDER or len(self.master_encryption_key) < 32:
                problems.append("CHIMERA_MASTER_ENCRYPTION_KEY must be set in production")
            if self.uses_sqlite:
                problems.append("SQLite unsupported in production; point CHIMERA_DATABASE_URL at PostgreSQL")
            if "*" in self.cors_origins:
                problems.append("CHIMERA_CORS_ORIGINS must not contain '*' in production")
            if self.allow_private_target_hosts:
                problems.append("CHIMERA_ALLOW_PRIVATE_TARGET_HOSTS must be false in production (SSRF)")
            if self.debug_errors:
                problems.append("CHIMERA_DEBUG_ERRORS must be false in production")
        if self.llm_provider == "anthropic" and not self.anthropic_api_key:
            problems.append("CHIMERA_LLM_PROVIDER=anthropic requires CHIMERA_ANTHROPIC_API_KEY")
        return problems

    def sync_database_url(self) -> str:
        """Alembic runs synchronously; translate the async driver away."""
        url = self.database_url
        if url.startswith("sqlite+aiosqlite"):
            return url.replace("sqlite+aiosqlite", "sqlite")
        if "+asyncpg" in url:
            return url.replace("+asyncpg", "")
        return url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()


def settings_for_tests(**overrides) -> Settings:
    base: dict[str, object] = {
        "environment": "test",
        "database_url": "sqlite+aiosqlite:///:memory:",
        "llm_provider": "replay",
        "secret_key": "test-secret-key-at-least-32-bytes-long!!",
        "master_encryption_key": "test-master-key-at-least-32-bytes-long!",
        "allow_private_target_hosts": True,
        "log_level": "WARNING",
        "bcrypt_rounds": 4,
        "redis_url": None,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]
