"""Prometheus instrumentation for authentication and operational monitoring.

Metric labels deliberately use bounded values (route templates, HTTP methods,
status codes, operation names and outcomes). Never attach email addresses,
user IDs, IP addresses, JWTs, refresh tokens, or MFA values to metric labels.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Callable

from prometheus_client import Counter, Gauge, Histogram, CONTENT_TYPE_LATEST, generate_latest

logger = logging.getLogger(__name__)

# HTTP-level metrics. Endpoint labels are FastAPI route templates, not raw URLs.
HTTP_REQUESTS_TOTAL = Counter(
    "auth_http_requests_total",
    "Total HTTP requests handled by the service",
    ["method", "endpoint", "status_code"],
)
AUTH_ERRORS_TOTAL = Counter(
    "auth_errors_total",
    "HTTP errors returned by authentication, MFA, and user endpoints",
    ["error_type", "endpoint"],
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "auth_http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "endpoint"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

# Authentication and session lifecycle metrics.
AUTHENTICATION_ATTEMPTS_TOTAL = Counter(
    "auth_authentication_attempts_total",
    "Authentication attempts by method and outcome",
    ["method", "result"],
)
REFRESH_TOKEN_OPERATIONS_TOTAL = Counter(
    "auth_refresh_token_operations_total",
    "Refresh-token rotation and rejection outcomes",
    ["result"],
)
IP_LOCKOUT_EVENTS_TOTAL = Counter(
    "auth_ip_lockout_events_total",
    "Per-account and per-source-IP lockout events",
    ["result"],
)

# MFA operations are incremented by the real API/service paths, not merely defined.
MFA_OPERATIONS_TOTAL = Counter(
    "auth_mfa_operations_total",
    "MFA operations by operation type and outcome",
    ["operation", "result"],
)

# Database-derived gauges are refreshed whenever Prometheus scrapes /metrics.
REGISTERED_USERS = Gauge("auth_registered_users", "Total number of user accounts in the database")
ENABLED_USERS = Gauge("auth_enabled_users", "Number of user accounts enabled for authentication")
ACTIVE_USERS = Gauge(
    "auth_active_users",
    "Unique enabled users with at least one non-revoked, unexpired refresh session at the latest successful metrics scrape",
)
ACTIVE_REFRESH_SESSIONS = Gauge(
    "auth_active_refresh_sessions",
    "Number of non-revoked, unexpired refresh sessions belonging to enabled users",
)
DATABASE_METRICS_LAST_SUCCESS_TIMESTAMP = Gauge(
    "auth_database_metrics_last_success_timestamp_seconds",
    "Unix timestamp of the last successful database-derived metrics collection",
)
DATABASE_METRICS_COLLECTION_ERRORS_TOTAL = Counter(
    "auth_database_metrics_collection_errors_total",
    "Failed attempts to refresh database-derived metrics",
)

# -1 = not checked yet, 0 = last connection attempt failed, 1 = last ping succeeded.
REDIS_CONNECTION_STATUS = Gauge(
    "auth_redis_connection_status",
    "Last observed Redis connection state: -1 unknown, 0 unavailable, 1 connected",
)
REDIS_CONNECTION_FAILURES_TOTAL = Counter(
    "auth_redis_connection_failures_total",
    "Redis connection or operation failures observed by the application",
)
REDIS_CONNECTION_STATUS.set(-1)


def record_authentication_attempt(method: str, result: str) -> None:
    """Record a bounded authentication method/outcome pair."""
    AUTHENTICATION_ATTEMPTS_TOTAL.labels(method=method, result=result).inc()


def record_mfa_operation(operation: str, result: str) -> None:
    """Record a bounded MFA operation/outcome pair."""
    MFA_OPERATIONS_TOTAL.labels(operation=operation, result=result).inc()


def record_refresh_token_operation(result: str) -> None:
    """Record a refresh-token lifecycle outcome."""
    REFRESH_TOKEN_OPERATIONS_TOTAL.labels(result=result).inc()


def record_ip_lockout(result: str = "applied") -> None:
    """Record a per-IP lockout event without exposing the IP as a label."""
    IP_LOCKOUT_EVENTS_TOTAL.labels(result=result).inc()


def set_redis_connection_status(available: bool) -> None:
    """Store the most recently observed Redis connection state."""
    REDIS_CONNECTION_STATUS.set(1 if available else 0)
    if not available:
        REDIS_CONNECTION_FAILURES_TOTAL.inc()


def refresh_database_metrics(session_factory: Callable | None = None, db_session=None) -> bool:
    """Refresh account/session gauges without making /metrics fail if DB is down.

    ``auth_active_users`` is intentionally defined as users with at least one
    valid refresh session, not users who are literally online at this instant.
    The value is recalculated on each Prometheus scrape. Only aggregate counts
    are exported; no personal or credential data is exposed.

    ``session_factory`` is injectable for isolated tests. Production uses the
    application's normal SQLAlchemy SessionLocal factory.
    """
    db = db_session
    owns_session = db_session is None
    try:
        if owns_session and session_factory is None:
            from app.database import SessionLocal

            session_factory = SessionLocal
        from sqlalchemy import func

        from app.models import RefreshToken, User

        if owns_session:
            db = session_factory()
        now = datetime.now(timezone.utc)

        registered_count = db.query(func.count(User.id)).scalar() or 0
        enabled_count = (
            db.query(func.count(User.id)).filter(User.is_active.is_(True)).scalar() or 0
        )
        active_sessions, active_users = (
            db.query(
                func.count(RefreshToken.id),
                func.count(func.distinct(RefreshToken.user_id)),
            )
            .join(User, User.id == RefreshToken.user_id)
            .filter(
                User.is_active.is_(True),
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now,
            )
            .one()
        )

        REGISTERED_USERS.set(registered_count)
        ENABLED_USERS.set(enabled_count)
        ACTIVE_REFRESH_SESSIONS.set(active_sessions or 0)
        ACTIVE_USERS.set(active_users or 0)
        DATABASE_METRICS_LAST_SUCCESS_TIMESTAMP.set(time.time())
        return True
    except Exception:
        DATABASE_METRICS_COLLECTION_ERRORS_TOTAL.inc()
        logger.exception("database_metrics_collection_failed")
        return False
    finally:
        if owns_session and db is not None:
            db.close()


def get_metrics() -> str:
    """Return all process metrics in Prometheus exposition format."""
    return generate_latest().decode("utf-8")


def get_metrics_content_type() -> str:
    """Return the Prometheus exposition content type."""
    return CONTENT_TYPE_LATEST
