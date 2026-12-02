"""Legacy plaintext MFA secret migration tests (F-12)."""

import pytest

from app.database import get_db
from app.main import app
from app.crypto import (
    encrypt_secret,
    decrypt_secret,
    migrate_legacy_mfa_secrets,
)
from app.models import MFASecret, User


def test_encrypt_and_decrypt_secret(client):
    """F-12: Encrypted secrets round-trip correctly."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    encrypted = encrypt_secret("my-totp-secret-base32")
    assert encrypted.startswith("enc:v1:"), "Encrypted value must have enc:v1: prefix"

    decrypted = decrypt_secret(encrypted)
    assert decrypted == "my-totp-secret-base32"


def test_decrypt_rejects_plaintext(client):
    """F-12: decrypt_secret rejects unencrypted stored values."""
    result = decrypt_secret("raw-plaintext-secret")
    assert result == "", "Plaintext (non-prefixed) values must be rejected"


def test_decrypt_rejects_invalid_ciphertext(client):
    """F-12: Invalid ciphertext is rejected."""
    result = decrypt_secret("enc:v1:invalidciphertext!!!")
    assert result == "", "Invalid ciphertext must be rejected"


def test_migrate_legacy_plaintext_secret(client):
    """F-12: Legacy plaintext MFA secrets are encrypted in place."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()

        # Insert a legacy plaintext MFA secret (no enc:v1: prefix)
        mfa = MFASecret(
            user_id=user.id,
            secret="legacy-plaintext-secret",
            backup_codes=None,
            is_verified=True,
        )
        db.add(mfa)
        db.commit()

        # Verify it's plaintext
        stored = db.query(MFASecret).filter(MFASecret.user_id == user.id).first()
        assert stored.secret == "legacy-plaintext-secret"
        assert not stored.secret.startswith("enc:v1:")

        # Run migration
        migrated = migrate_legacy_mfa_secrets(db)
        assert migrated == 1

        # Verify the value is now encrypted
        stored = db.query(MFASecret).filter(MFASecret.user_id == user.id).first()
        assert stored.secret.startswith("enc:v1:")

        # Decrypt to confirm the original value is preserved
        assert decrypt_secret(stored.secret) == "legacy-plaintext-secret"
    finally:
        db.close()


def test_migration_is_idempotent(client):
    """F-12: Running migration twice does not re-encrypt or duplicate."""
    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()

        encrypted = encrypt_secret("already-encrypted-secret")
        mfa = MFASecret(
            user_id=user.id,
            secret=encrypted,
            backup_codes=None,
            is_verified=True,
        )
        db.add(mfa)
        db.commit()

        # First run: nothing to migrate
        migrated_1 = migrate_legacy_mfa_secrets(db)
        assert migrated_1 == 0

        # Second run: still nothing
        migrated_2 = migrate_legacy_mfa_secrets(db)
        assert migrated_2 == 0

        # Value unchanged
        stored = db.query(MFASecret).filter(MFASecret.user_id == user.id).first()
        assert stored.secret == encrypted
    finally:
        db.close()




def test_application_lifespan_migrates_legacy_mfa_before_serving(monkeypatch):
    """The FastAPI startup path migrates legacy MFA secrets before requests."""
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app import database as database_module
    from app.config import settings
    from app.database import Base

    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    testing_session_local = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False
    )
    monkeypatch.setattr(database_module, "engine", test_engine)
    monkeypatch.setattr(database_module, "SessionLocal", testing_session_local)
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(settings, "MFA_ENCRYPTION_KEY", "lifespan-test-encryption-key")

    Base.metadata.create_all(bind=test_engine)
    setup_db = testing_session_local()
    try:
        user = User(
            full_name="Lifespan User",
            email="lifespan@example.com",
            password_hash="unused-test-hash",
            role="engineer",
            is_active=True,
        )
        setup_db.add(user)
        setup_db.commit()
        setup_db.add(
            MFASecret(
                user_id=user.id,
                secret="legacy-startup-plaintext-secret",
                backup_codes=None,
                is_verified=True,
            )
        )
        setup_db.commit()
    finally:
        setup_db.close()

    try:
        # Entering TestClient runs FastAPI's lifespan startup. No request has
        # been sent yet, so the database must already contain ciphertext.
        with TestClient(app) as test_client:
            verification_db = testing_session_local()
            try:
                stored = verification_db.query(MFASecret).one()
                assert stored.secret.startswith("enc:v1:")
                assert decrypt_secret(stored.secret) == "legacy-startup-plaintext-secret"
            finally:
                verification_db.close()

            assert test_client.get("/health").status_code == 200
    finally:
        test_engine.dispose()
