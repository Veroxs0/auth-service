"""Application settings using Pydantic Settings."""

from functools import lru_cache

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings


DEV_JWT_SECRET = "change-this-secret-key-in-development-only"
PRODUCTION_ENVIRONMENTS = {"production", "prod"}


class Settings(BaseSettings):
    ENVIRONMENT: str = Field(default="development")
    JWT_SECRET_KEY: str = Field(default=DEV_JWT_SECRET)
    MFA_ENCRYPTION_KEY: str = Field(default="")
    METRICS_TOKEN: str = Field(default="")
    JWT_ISSUER: str = Field(default="auth-service")
    JWT_AUDIENCE: str = Field(default="auth-service-api")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=60)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=30)
    MFA_CHALLENGE_EXPIRE_MINUTES: int = Field(default=5)
    MAX_ACTIVE_SESSIONS: int = Field(default=5)
    ALLOWED_HOSTS: str = Field(default="127.0.0.1,localhost,testserver")
    TRUST_PROXY_HEADERS: bool = Field(default=False)
    TRUSTED_PROXIES: str = Field(default="")
    RATE_LIMIT_STORAGE_URI: str = Field(default="memory://")
    DATABASE_URL: str = Field(default="sqlite:///./auth.db")
    LOG_LEVEL: str = Field(default="INFO")

    @field_validator("JWT_SECRET_KEY")
    @classmethod
    def validate_jwt_secret(cls, v: str, info) -> str:
        env = str(info.data.get("ENVIRONMENT", "development")).lower()
        if env in PRODUCTION_ENVIRONMENTS and (
            not v
            or len(v) < 32
            or v == DEV_JWT_SECRET
            or v.startswith("replace-this")
        ):
            raise ValueError(
                "JWT_SECRET_KEY must be a unique value of at least 32 characters in production"
            )
        return v

    @field_validator("ALLOWED_HOSTS")
    @classmethod
    def validate_allowed_hosts(cls, v: str) -> str:
        hosts = [h.strip() for h in v.split(",") if h.strip()]
        if not hosts or "*" in hosts:
            raise ValueError("ALLOWED_HOSTS must contain explicit hosts and cannot include '*'")
        return ",".join(hosts)

    @field_validator("ACCESS_TOKEN_EXPIRE_MINUTES")
    @classmethod
    def validate_access_ttl(cls, v: int) -> int:
        if v < 1 or v > 60:
            raise ValueError("ACCESS_TOKEN_EXPIRE_MINUTES must be between 1 and 60")
        return v

    @field_validator("REFRESH_TOKEN_EXPIRE_DAYS")
    @classmethod
    def validate_refresh_ttl(cls, v: int) -> int:
        if v < 1 or v > 30:
            raise ValueError("REFRESH_TOKEN_EXPIRE_DAYS must be between 1 and 30")
        return v

    @field_validator("MFA_CHALLENGE_EXPIRE_MINUTES")
    @classmethod
    def validate_mfa_ttl(cls, v: int) -> int:
        if v < 1 or v > 15:
            raise ValueError("MFA_CHALLENGE_EXPIRE_MINUTES must be between 1 and 15")
        return v

    @field_validator("MAX_ACTIVE_SESSIONS")
    @classmethod
    def validate_session_cap(cls, v: int) -> int:
        if v < 1 or v > 20:
            raise ValueError("MAX_ACTIVE_SESSIONS must be between 1 and 20")
        return v

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.ENVIRONMENT.lower() not in PRODUCTION_ENVIRONMENTS:
            return self
        if len(self.MFA_ENCRYPTION_KEY) < 32 or self.MFA_ENCRYPTION_KEY.startswith("replace-this"):
            raise ValueError("MFA_ENCRYPTION_KEY must be at least 32 characters in production")
        if self.MFA_ENCRYPTION_KEY == self.JWT_SECRET_KEY:
            raise ValueError("MFA_ENCRYPTION_KEY must differ from JWT_SECRET_KEY in production")
        if len(self.METRICS_TOKEN) < 16 or self.METRICS_TOKEN.startswith("replace-this"):
            raise ValueError("METRICS_TOKEN must be at least 16 characters in production")
        if self.RATE_LIMIT_STORAGE_URI.startswith("memory://"):
            raise ValueError("Production rate limiting must use shared Redis storage")
        return self

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "case_sensitive": True,
        "extra": "ignore",
    }


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
