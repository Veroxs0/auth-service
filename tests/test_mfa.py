"""MFA security regression tests (F-10 MFA coverage)."""

import pyotp
import pytest

from app.database import get_db
from app.main import app, limiter
from app.mfa.service import (
    consume_backup_code,
    consume_totp,
    get_mfa_secret,
    is_mfa_enabled,
    store_pending_mfa,
    mark_mfa_verified,
    disable_mfa,
    generate_secret,
    generate_backup_codes,
)
from app.models import User


def _enable_mfa_for_user(db, user):
    """Helper: enable MFA for a user directly in the database."""
    secret = generate_secret()
    codes = generate_backup_codes()
    store_pending_mfa(db, user, secret, codes)
    mark_mfa_verified(db, user)
    return secret


def _get_totp_code(secret: str) -> str:
    return pyotp.TOTP(secret).now()


def test_mfa_setup_and_totp_verification(client):
    """F-10: MFA setup stores a secret; TOTP verification succeeds."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        secret = _enable_mfa_for_user(db, user)
    finally:
        db.close()

    db = next(app.dependency_overrides[get_db]())
    try:
        assert is_mfa_enabled(db, 1) is True
        mfa = get_mfa_secret(db, 1)
        assert mfa is not None
        assert mfa.secret.startswith("enc:v1:"), "MFA secret must be encrypted at rest"
    finally:
        db.close()

    # Valid TOTP code verifies
    code = _get_totp_code(secret)
    db = next(app.dependency_overrides[get_db]())
    try:
        mfa = get_mfa_secret(db, 1, for_update=True)
        assert consume_totp(mfa, code) is True
    finally:
        db.close()


def test_mfa_totp_replay_prevention(client):
    """F-10: TOTP replay is blocked (same step cannot be reused)."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        secret = _enable_mfa_for_user(db, user)
    finally:
        db.close()

    code = _get_totp_code(secret)
    db = next(app.dependency_overrides[get_db]())
    try:
        mfa = get_mfa_secret(db, 1, for_update=True)
        assert consume_totp(mfa, code) is True
        # Same code/step must be rejected
        assert consume_totp(mfa, code) is False
    finally:
        db.close()


def test_mfa_backup_code_single_use(client):
    """F-10: Backup codes can only be used once."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        codes = generate_backup_codes()
        store_pending_mfa(db, user, generate_secret(), codes)
        mark_mfa_verified(db, user)

        mfa = get_mfa_secret(db, 1, for_update=True)
        code = codes[0]
        assert consume_backup_code(mfa, code) is True
        # Same code must be rejected after use
        assert consume_backup_code(mfa, code) is False
    finally:
        db.close()


def test_mfa_disable_behavior(client):
    """F-10: MFA disable clears the secret and verification state."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        _enable_mfa_for_user(db, user)
        assert is_mfa_enabled(db, 1) is True

        disable_mfa(db, user)
        assert is_mfa_enabled(db, 1) is False
        mfa = get_mfa_secret(db, 1)
        assert mfa.secret == ""
        assert mfa.backup_codes is None
    finally:
        db.close()


def test_login_requires_mfa_when_enabled(client):
    """F-10: Login returns mfa_required when MFA is enabled."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        _enable_mfa_for_user(db, user)
    finally:
        db.close()

    response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["mfa_required"] is True
    assert body["mfa_token"] is not None

