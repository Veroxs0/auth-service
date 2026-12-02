"""اختبارات التكامل مع قاعدة بيانات حقيقية (SQLite file)."""

import os
import tempfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db as _database_get_db
from app.main import app, limiter


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture()
def integration_client():
    """Integration client backed by PostgreSQL (TEST_DATABASE_URL) or a SQLite file."""
    limiter.reset()

    db_path = None
    engine = None
    try:
        if TEST_DATABASE_URL:
            engine = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
        else:
            db_fd, db_path = tempfile.mkstemp(suffix=".db")
            os.close(db_fd)
            engine = create_engine(
                f"sqlite:///{db_path}",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )

        testing_session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
        Base.metadata.create_all(bind=engine)

        def override_get_db():
            db = testing_session_local()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[_database_get_db] = override_get_db
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        limiter.reset()
        if engine is not None:
            Base.metadata.drop_all(bind=engine)
            engine.dispose()
        if db_path and os.path.exists(db_path):
            try:
                os.unlink(db_path)
            except PermissionError:
                pass


def test_full_auth_flow_with_real_db(integration_client):
    """اختبار تدفق المصادقة الكامل مع قاعدة بيانات حقيقية."""
    # 1. تسجيل مستخدم جديد
    register_response = integration_client.post("/auth/register", json={
        "full_name": "Integration Test User",
        "email": "integration@example.com",
        "password": "StrongPass1"
    })
    assert register_response.status_code == 201

    # 2. تسجيل دخول
    login_response = integration_client.post("/auth/login", json={
        "email": "INTEGRATION@example.com",
        "password": "StrongPass1"
    })
    assert login_response.status_code == 200
    tokens = login_response.json()
    assert "access_token" in tokens
    assert "refresh_token" in tokens

    # 3. الوصول إلى النقطة المحمية
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    me_response = integration_client.get("/users/me", headers=headers)
    assert me_response.status_code == 200
    assert me_response.json()["email"] == "integration@example.com"

    # 4. تجديد التوكن
    refresh_response = integration_client.post("/auth/refresh", json={
        "refresh_token": tokens["refresh_token"]
    })
    assert refresh_response.status_code == 200

    # 5. تسجيل الخروج
    rotated_tokens = refresh_response.json()
    logout_response = integration_client.post(
        "/auth/logout",
        json={"refresh_token": rotated_tokens["refresh_token"]},
        headers={"Authorization": f"Bearer {rotated_tokens['access_token']}"},
    )
    assert logout_response.status_code == 204

    # 6. التحقق من أن التوكن الملغى لا يعمل
    refresh_after_logout = integration_client.post("/auth/refresh", json={
        "refresh_token": rotated_tokens["refresh_token"]
    })
    assert refresh_after_logout.status_code == 401


def test_duplicate_email_rejected_with_real_db(integration_client):
    """اختبار رفض البريد المكرر مع قاعدة بيانات حقيقية."""
    integration_client.post("/auth/register", json={
        "full_name": "Test User",
        "email": "dup@example.com",
        "password": "StrongPass1"
    })

    response = integration_client.post("/auth/register", json={
        "full_name": "Test User 2",
        "email": "DUP@example.com",
        "password": "StrongPass1"
    })
    assert response.status_code == 409


def test_failed_login_attempts_do_not_globally_lock_account(integration_client, monkeypatch):
    """Repeated failures must not let one client lock the account for everyone."""
    from app.models import User
    from app.services import auth_service

    monkeypatch.setattr(auth_service, "_get_redis_client", lambda: None)

    integration_client.post("/auth/register", json={
        "full_name": "Lock Test User",
        "email": "lock@example.com",
        "password": "StrongPass1"
    })
    for _ in range(5):
        response = integration_client.post("/auth/login", json={
            "email": "lock@example.com",
            "password": "WrongPass1"
        })
        assert response.status_code == 401

    # Without Redis, the endpoint limiter is the fallback and the account itself
    # must remain unlocked; per-IP Redis lockout is covered by unit regressions.
    db_generator = app.dependency_overrides[_database_get_db]()
    db = next(db_generator)
    try:
        user = db.query(User).filter(User.email == "lock@example.com").one()
        assert user.failed_login_attempts == 5
        assert user.locked_until is None
    finally:
        db.close()
        db_generator.close()

    success = integration_client.post("/auth/login", json={
        "email": "lock@example.com",
        "password": "StrongPass1"
    })
    assert success.status_code == 200


def test_rate_limiting_with_real_db(integration_client):
    """اختبار معدل الطلبات مع قاعدة بيانات حقيقية."""
    limiter.reset()
    payload = {"email": "ratelimit@example.com", "password": "WrongPass1"}
    responses = [integration_client.post("/auth/login", json=payload) for _ in range(21)]

    assert all(r.status_code == 401 for r in responses[:20])
    assert responses[-1].status_code == 429


# ---------------------------------------------------------------------------
# F-07: Rate-limit bypass via X-Forwarded-For
# ---------------------------------------------------------------------------

def test_rate_limit_cannot_be_bypassed_with_forged_x_forwarded_for(integration_client):
    """F-07: Forged X-Forwarded-For from an untrusted client cannot bypass rate limits."""
    limiter.reset()
    payload = {"email": "xff@example.com", "password": "WrongPass1"}

    # Direct request with forged X-Forwarded-For (no trusted proxy configured)
    responses = [
        integration_client.post(
            "/auth/login",
            json=payload,
            headers={"X-Forwarded-For": "1.2.3.4"},
        )
        for _ in range(21)
    ]

    # All requests should be rate-limited by the real client IP, not the forged header
    assert all(r.status_code == 401 for r in responses[:20])
    assert responses[-1].status_code == 429


def test_rate_limit_invalid_x_forwarded_for(integration_client):
    """F-07: Malformed X-Forwarded-For is safely ignored."""
    limiter.reset()
    payload = {"email": "xffbad@example.com", "password": "WrongPass1"}

    responses = [
        integration_client.post(
            "/auth/login",
            json=payload,
            headers={"X-Forwarded-For": "not-an-ip-address"},
        )
        for _ in range(21)
    ]

    assert all(r.status_code == 401 for r in responses[:20])
    assert responses[-1].status_code == 429


# ---------------------------------------------------------------------------
# F-08: Account lockout DoS protection
# ---------------------------------------------------------------------------

def test_account_failure_counter_is_bounded(integration_client, monkeypatch):
    """F-08: Account-wide telemetry is capped and never creates a global lock."""
    from app.models import User
    from app.services import auth_service

    monkeypatch.setattr(auth_service, "_get_redis_client", lambda: None)

    integration_client.post("/auth/register", json={
        "full_name": "Progressive Lock User",
        "email": "progressive@example.com",
        "password": "StrongPass1"
    })
    for _ in range(8):
        response = integration_client.post("/auth/login", json={
            "email": "progressive@example.com",
            "password": "WrongPass1"
        })
        assert response.status_code == 401

    db_generator = app.dependency_overrides[_database_get_db]()
    db = next(db_generator)
    try:
        user = db.query(User).filter(User.email == "progressive@example.com").one()
        assert user.failed_login_attempts == 5
        assert user.locked_until is None
    finally:
        db.close()
        db_generator.close()


def test_generic_response_for_existing_and_nonexistent_users(integration_client):
    """F-08: Generic 401 for both existing and nonexistent users (no enumeration)."""
    existing = integration_client.post("/auth/login", json={
        "email": "nonexistent@example.com",
        "password": "WrongPass1"
    })
    assert existing.status_code == 401
    assert existing.json()["detail"] == "Invalid email or password"

    # Register a user then attempt wrong password
    integration_client.post("/auth/register", json={
        "full_name": "Enum User",
        "email": "enum@example.com",
        "password": "StrongPass1"
    })
    wrong = integration_client.post("/auth/login", json={
        "email": "enum@example.com",
        "password": "WrongPass1"
    })
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == "Invalid email or password"
