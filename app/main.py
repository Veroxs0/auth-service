"""Auth Service application entry point."""

from contextlib import asynccontextmanager
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from slowapi.errors import RateLimitExceeded
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.rate_limit import limiter
from app.api.v1 import auth as auth_router
from app.api.v1 import health as health_router
from app.api.v1 import mfa as mfa_router
from app.api.v1 import users as users_router
from app.config import settings
from app.database import check_database_health, get_db, init_database
from app.logging_config import setup_logging
from app.middleware.metrics_middleware import MetricsMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.monitoring.metrics import (
    get_metrics,
    get_metrics_content_type,
    refresh_database_metrics,
)

setup_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_database()
    yield


def _validate_metrics_token(provided: str | None) -> bool:
    if not settings.METRICS_TOKEN:
        return settings.ENVIRONMENT.lower() not in {"production", "prod"}
    if not provided:
        return False
    return secrets.compare_digest(provided, settings.METRICS_TOKEN)


def require_metrics_token(
    x_metrics_token: str | None = Header(default=None, alias="X-Metrics-Token"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> None:
    provided = x_metrics_token
    if provided is None and authorization is not None:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            provided = parts[1]

    if not settings.METRICS_TOKEN:
        # Token not configured: allow in development, unavailable in production
        if settings.ENVIRONMENT.lower() in {"production", "prod"}:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Operational endpoint unavailable")
        return

    # Token is configured: credentials are required
    if not _validate_metrics_token(provided):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid operational token")


def create_app() -> FastAPI:
    allowed_hosts = [host.strip() for host in settings.ALLOWED_HOSTS.split(",") if host.strip()]
    app = FastAPI(
        title="Auth Service",
        description="Authentication and session management service",
        version="2.0.0",
        lifespan=lifespan,
    )
    app.state.limiter = limiter
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(MetricsMiddleware)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Too many requests. Please try again later."},
            headers={"Retry-After": "60"},
        )

    @app.get("/metrics", include_in_schema=False, dependencies=[Depends(require_metrics_token)])
    def metrics(db=Depends(get_db)):
        # Refresh aggregate account/session gauges at scrape time using the
        # request-scoped session. Collection is fail-soft: if PostgreSQL is
        # unavailable, /metrics still returns process metrics and exposes an
        # observable collection-error counter.
        refresh_database_metrics(db_session=db)
        return PlainTextResponse(content=get_metrics(), media_type=get_metrics_content_type())

    @app.get("/db-health", include_in_schema=False, dependencies=[Depends(require_metrics_token)])
    def db_health():
        healthy = check_database_health()
        return {
            "database": "connected" if healthy else "disconnected",
            "url": settings.DATABASE_URL.split("://")[0] + "://***",
        }

    app.include_router(health_router.router)
    app.include_router(auth_router.router)
    app.include_router(users_router.router)
    app.include_router(mfa_router.router)
    return app


app = create_app()

__all__ = ["app", "create_app", "limiter"]
