"""Encryption and keyed hashing for MFA material at rest."""

import base64
import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from app.config import settings
from app.logging_config import get_security_logger
from app.models import MFASecret

security_logger = get_security_logger()

_PREFIX = "enc:v1:"


def _fernet() -> Fernet:
    raw = settings.MFA_ENCRYPTION_KEY or settings.JWT_SECRET_KEY
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(value: str) -> str:
    token = _fernet().encrypt(value.encode("utf-8")).decode("utf-8")
    return f"{_PREFIX}{token}"


def decrypt_secret(value: str) -> str:
    if not value:
        return ""
    if not value.startswith(_PREFIX):
        # Reject unencrypted stored values: only ciphertext produced by
        # encrypt_secret() is accepted. Legacy plaintext must be migrated first.
        security_logger.warning(
            "mfa_plaintext_secret_rejected",
            extra={"has_value": bool(value)},
        )
        return ""
    try:
        return _fernet().decrypt(value.removeprefix(_PREFIX).encode("utf-8")).decode("utf-8")
    except InvalidToken:
        security_logger.warning("mfa_invalid_ciphertext_rejected")
        return ""


def hash_backup_code(code: str) -> str:
    raw = settings.MFA_ENCRYPTION_KEY or settings.JWT_SECRET_KEY
    digest = hmac.new(
        raw.encode("utf-8"),
        code.strip().upper().encode("utf-8"),
        hashlib.sha256,
    )
    return digest.hexdigest()


def backup_codes_match(presented: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_backup_code(presented), stored_hash)


def migrate_legacy_mfa_secrets(db: Session) -> int:
    """Encrypt any legacy plaintext MFA secrets still stored without the enc:v1: prefix.

    Returns the number of records migrated. Idempotent: already-encrypted records
    are skipped. Runs in a single transaction; on failure, no records are modified.
    """
    migrated = 0
    # Serialize concurrent startup migrations. SKIP LOCKED is intentionally
    # not used: an instance must not skip a plaintext row locked by another
    # instance and begin serving requests before that row is encrypted. A
    # regular row lock waits for the first transaction to commit or roll back.
    secrets_to_migrate = (
        db.query(MFASecret)
        .filter(
            MFASecret.secret.is_not(None),
            MFASecret.secret != "",
            MFASecret.secret.notlike(f"{_PREFIX}%"),
        )
        .order_by(MFASecret.id.asc())
        .with_for_update()
        .all()
    )

    for record in secrets_to_migrate:
        plaintext = record.secret
        try:
            record.secret = encrypt_secret(plaintext)
            record.updated_at = datetime.now(timezone.utc)
            migrated += 1
        except Exception:
            security_logger.exception(
                "mfa_legacy_migration_failed",
                extra={"user_id": record.user_id},
            )
            raise

    if migrated > 0:
        db.commit()
        security_logger.info(
            "mfa_legacy_migration_complete",
            extra={"migrated": migrated},
        )

    return migrated
