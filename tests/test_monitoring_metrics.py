"""Regression tests for real Prometheus application instrumentation."""

from datetime import datetime, timedelta, timezone

import pyotp
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base
from app.middleware.metrics_middleware import is_auth_related_endpoint
from app.models import RefreshToken, User
from app.monitoring.metrics import (
    ACTIVE_REFRESH_SESSIONS,
    ACTIVE_USERS,
    AUTHENTICATION_ATTEMPTS_TOTAL,
    DATABASE_METRICS_COLLECTION_ERRORS_TOTAL,
    ENABLED_USERS,
    MFA_OPERATIONS_TOTAL,
    REFRESH_TOKEN_OPERATIONS_TOTAL,
    REGISTERED_USERS,
    refresh_database_metrics,
)


def _sample(metric, **labels):
    return metric.labels(**labels)._value.get()


def test_database_gauges_count_only_enabled_users_with_valid_sessions():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    test_session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db = test_session_factory()
    now = datetime.now(timezone.utc)

    try:
        active_one = User(full_name="Active One", email="active1@example.com", password_hash="hash", is_active=True)
        active_two = User(full_name="Active Two", email="active2@example.com", password_hash="hash", is_active=True)
        disabled = User(full_name="Disabled", email="disabled@example.com", password_hash="hash", is_active=False)
        db.add_all([active_one, active_two, disabled])
        db.flush()

        db.add_all(
            [
                RefreshToken(token_hash="a" * 64, user_id=active_one.id, created_at=now, expires_at=now + timedelta(days=1)),
                RefreshToken(token_hash="b" * 64, user_id=active_one.id, created_at=now, expires_at=now + timedelta(days=1)),
                RefreshToken(token_hash="c" * 64, user_id=active_two.id, created_at=now, expires_at=now + timedelta(days=1)),
                RefreshToken(token_hash="d" * 64, user_id=disabled.id, created_at=now, expires_at=now + timedelta(days=1)),
                RefreshToken(token_hash="e" * 64, user_id=active_two.id, created_at=now, expires_at=now - timedelta(days=1)),
                RefreshToken(token_hash="f" * 64, user_id=active_two.id, created_at=now, expires_at=now + timedelta(days=1), revoked_at=now),
            ]
        )
        db.commit()
    finally:
        db.close()

    try:
        assert refresh_database_metrics(test_session_factory) is True
        assert REGISTERED_USERS._value.get() == 3
        assert ENABLED_USERS._value.get() == 2
        assert ACTIVE_USERS._value.get() == 2
        assert ACTIVE_REFRESH_SESSIONS._value.get() == 3
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_database_metric_collection_failure_is_non_fatal_and_counted():
    before = DATABASE_METRICS_COLLECTION_ERRORS_TOTAL._value.get()

    def unavailable_database():
        raise ConnectionError("test database unavailable")

    assert refresh_database_metrics(unavailable_database) is False
    assert DATABASE_METRICS_COLLECTION_ERRORS_TOTAL._value.get() == before + 1


def test_authentication_and_mfa_instrumentation_records_bounded_outcomes():
    auth_before = _sample(AUTHENTICATION_ATTEMPTS_TOTAL, method="password", result="success")
    mfa_before = _sample(MFA_OPERATIONS_TOTAL, operation="setup", result="success")

    AUTHENTICATION_ATTEMPTS_TOTAL.labels(method="password", result="success").inc()
    MFA_OPERATIONS_TOTAL.labels(operation="setup", result="success").inc()

    assert _sample(AUTHENTICATION_ATTEMPTS_TOTAL, method="password", result="success") == auth_before + 1
    assert _sample(MFA_OPERATIONS_TOTAL, operation="setup", result="success") == mfa_before + 1


def test_mfa_api_lifecycle_emits_setup_verify_login_and_disable_metrics(client):
    register = client.post(
        "/auth/register",
        json={"full_name": "Metrics User", "email": "metrics@example.com", "password": "StrongPass1"},
    )
    assert register.status_code == 201
    auth_failure_before = _sample(AUTHENTICATION_ATTEMPTS_TOTAL, method="password", result="failure")
    failed_login = client.post("/auth/login", json={"email": "metrics@example.com", "password": "WrongPass1"})
    assert failed_login.status_code == 401
    assert _sample(AUTHENTICATION_ATTEMPTS_TOTAL, method="password", result="failure") == auth_failure_before + 1

    login = client.post("/auth/login", json={"email": "metrics@example.com", "password": "StrongPass1"})
    assert login.status_code == 200
    assert _sample(AUTHENTICATION_ATTEMPTS_TOTAL, method="password", result="success") >= 1
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    setup = client.post("/mfa/setup", headers=headers, json={})
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    backup_codes = setup.json()["backup_codes"]
    assert _sample(MFA_OPERATIONS_TOTAL, operation="setup", result="success") >= 1

    invalid_verify = client.post("/mfa/verify", headers=headers, json={"token": "not-a-valid-code"})
    assert invalid_verify.status_code == 401
    assert _sample(MFA_OPERATIONS_TOTAL, operation="verify", result="failure") >= 1

    verify = client.post("/mfa/verify", headers=headers, json={"token": pyotp.TOTP(secret).now()})
    assert verify.status_code == 200
    assert _sample(MFA_OPERATIONS_TOTAL, operation="verify", result="success") >= 1

    mfa_login = client.post("/auth/login", json={"email": "metrics@example.com", "password": "StrongPass1"})
    assert mfa_login.status_code == 200
    assert mfa_login.json()["mfa_required"] is True
    complete = client.post(
        "/auth/login/mfa",
        json={"mfa_token": mfa_login.json()["mfa_token"], "code": backup_codes[0]},
    )
    assert complete.status_code == 200
    assert _sample(MFA_OPERATIONS_TOTAL, operation="login", result="success") >= 1

    authenticated_headers = {"Authorization": f"Bearer {complete.json()['access_token']}"}
    disable = client.post(
        "/mfa/disable",
        headers=authenticated_headers,
        json={"password": "StrongPass1", "token": backup_codes[1]},
    )
    assert disable.status_code == 200
    assert _sample(MFA_OPERATIONS_TOTAL, operation="disable", result="success") >= 1


def test_http_errors_are_classified_as_auth_errors_only_for_auth_routes():
    assert is_auth_related_endpoint("/auth/login") is True
    assert is_auth_related_endpoint("/mfa/verify") is True
    assert is_auth_related_endpoint("/users/me") is True
    assert is_auth_related_endpoint("/health") is False
    assert is_auth_related_endpoint("/metrics") is False
    assert is_auth_related_endpoint("/docs") is False


def test_refresh_token_rotation_and_reuse_emit_metrics(client):
    register = client.post(
        "/auth/register",
        json={"full_name": "Refresh Metrics", "email": "refresh-metrics@example.com", "password": "StrongPass1"},
    )
    assert register.status_code == 201
    login = client.post("/auth/login", json={"email": "refresh-metrics@example.com", "password": "StrongPass1"})
    assert login.status_code == 200
    original_refresh = login.json()["refresh_token"]

    success_before = _sample(REFRESH_TOKEN_OPERATIONS_TOTAL, result="success")
    rotated = client.post("/auth/refresh", json={"refresh_token": original_refresh})
    assert rotated.status_code == 200
    assert _sample(REFRESH_TOKEN_OPERATIONS_TOTAL, result="success") == success_before + 1

    reuse_before = _sample(REFRESH_TOKEN_OPERATIONS_TOTAL, result="reuse_detected")
    replay = client.post("/auth/refresh", json={"refresh_token": original_refresh})
    assert replay.status_code == 401
    assert _sample(REFRESH_TOKEN_OPERATIONS_TOTAL, result="reuse_detected") == reuse_before + 1


def test_metrics_endpoint_refreshes_database_gauges_from_request_session(client, monkeypatch):
    # Keep this test independent of auth tests that temporarily switch the
    # application into production metrics-token mode.
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(settings, "METRICS_TOKEN", "")

    register = client.post(
        "/auth/register",
        json={"full_name": "Scrape Metrics", "email": "scrape-metrics@example.com", "password": "StrongPass1"},
    )
    assert register.status_code == 201
    login = client.post("/auth/login", json={"email": "scrape-metrics@example.com", "password": "StrongPass1"})
    assert login.status_code == 200

    response = client.get("/metrics")
    assert response.status_code == 200
    exposition = response.text
    assert "auth_registered_users 1.0" in exposition
    assert "auth_enabled_users 1.0" in exposition
    assert "auth_active_users 1.0" in exposition
    assert "auth_active_refresh_sessions 1.0" in exposition
