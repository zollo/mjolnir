"""Application settings, loaded from environment variables."""
from __future__ import annotations

from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

_PLACEHOLDERS = {"", "change-me"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    env: str = Field(default="development", alias="MJOLNIR_ENV")
    app_version: str = Field(default="dev", alias="MJOLNIR_VERSION")
    # Where clients reach Mjolnir. It is written into every certificate (CRL and issuer
    # URLs), so changing it later only affects new certificates. Plain http is normal
    # here: CRLs and CA certificates are signed, and fetching them over TLS can loop.
    public_url: str = Field(default="http://localhost:8000", alias="MJOLNIR_PUBLIC_URL")

    # Where ACME clients reach Mjolnir, if not the public URL. Many clients insist on https.
    acme_url: str = Field(default="", alias="MJOLNIR_ACME_URL")

    # The https address people open in a browser, if not the ACME or public URL. Identity
    # providers send people back to <this>/api/auth/callback.
    ui_url: str = Field(default="", alias="MJOLNIR_UI_URL")
    session_hours: int = Field(default=8, ge=1, le=168, alias="MJOLNIR_SESSION_HOURS")

    # CA keys: encrypted files, never in the database.
    key_dir: str = Field(default="./keys", alias="MJOLNIR_KEY_DIR")
    key_passphrase: str = Field(default="change-me", alias="MJOLNIR_KEY_PASSPHRASE", repr=False)

    # Refuse algorithms that FIPS 140-3 modules don't approve. This is a policy switch only:
    # it does not make the crypto library underneath a validated one.
    fips_algorithms_only: bool = Field(default=False, alias="MJOLNIR_FIPS_ALGORITHMS_ONLY")

    # DNS servers for ACME dns-01 checks, comma-separated. Empty: the system's.
    dns_resolvers: str = Field(default="", alias="MJOLNIR_DNS_RESOLVERS")

    postgres_user: str = Field(default="mjolnir", alias="POSTGRES_USER")
    postgres_password: str = Field(default="mjolnir", alias="POSTGRES_PASSWORD", repr=False)
    postgres_db: str = Field(default="mjolnir", alias="POSTGRES_DB")
    postgres_host: str = Field(default="localhost", alias="POSTGRES_HOST")
    postgres_port: int = Field(default=5432, alias="POSTGRES_PORT")
    database_url_override: str | None = Field(default=None, alias="DATABASE_URL", repr=False)
    db_null_pool: bool = Field(default=False, alias="DB_NULL_POOL")

    @model_validator(mode="after")
    def _require_real_secrets(self) -> Settings:
        if self.env == "production" and self.key_passphrase.strip() in _PLACEHOLDERS:
            raise ValueError("MJOLNIR_KEY_PASSPHRASE must be set in production")
        if not self.database_url.startswith("postgresql+asyncpg://"):
            raise ValueError("Mjolnir needs PostgreSQL (postgresql+asyncpg://…)")
        return self

    @property
    def browser_url(self) -> str:
        return (self.ui_url or self.acme_url or self.public_url).rstrip("/")

    @property
    def database_url(self) -> str:
        if self.database_url_override:
            return self.database_url_override
        return URL.create(
            "postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password,
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        ).render_as_string(hide_password=False)

    @property
    def sync_database_url(self) -> str:
        """Sync URL used by Alembic migrations."""
        return self.database_url.replace("+asyncpg", "+psycopg2", 1)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
