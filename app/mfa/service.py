"""TOTP MFA with encrypted secrets, hashed backup codes, and replay blocking."""

import base64
import json
import time
from datetime import datetime, timezone
from io import BytesIO

import pyotp
import qrcode
from sqlalchemy.orm import Session

from app.crypto import backup_codes_match, decrypt_secret, encrypt_secret, hash_backup_code
from app.models import MFASecret, User


def generate_secret() -> str:
    return pyotp.random_base32()


def generate_backup_codes(count: int = 8) -> list[str]:
    import secrets
    return [secrets.token_hex(4).upper() for _ in range(count)]


def get_totp_uri(secret: str, email: str, issuer: str = "Auth Service") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def generate_qr_code(data: str) -> str:
    img = qrcode.make(data)
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    return base64.b64encode(buffered.getvalue()).decode("utf-8")


def get_mfa_secret(db: Session, user_id: int, *, for_update: bool = False) -> MFASecret | None:
    query = db.query(MFASecret).filter(MFASecret.user_id == user_id)
    if for_update:
        query = query.with_for_update()
    return query.first()


def is_mfa_enabled(db: Session, user_id: int) -> bool:
    mfa = get_mfa_secret(db, user_id)
    return mfa is not None and bool(mfa.is_verified) and bool(mfa.secret)


def store_pending_mfa(db: Session, user: User, secret: str, backup_codes: list[str]) -> None:
    payload = json.dumps([hash_backup_code(code) for code in backup_codes])
    encrypted = encrypt_secret(secret)
    now = datetime.now(timezone.utc)
    existing = get_mfa_secret(db, user.id, for_update=True)
    if existing:
        existing.secret = encrypted
        existing.backup_codes = payload
        existing.is_verified = False
        existing.last_totp_step = None
        existing.updated_at = now
    else:
        db.add(MFASecret(user_id=user.id, secret=encrypted, backup_codes=payload, is_verified=False))
    user.is_mfa_enabled = False
    db.commit()


def mark_mfa_verified(db: Session, user: User) -> None:
    mfa = get_mfa_secret(db, user.id, for_update=True)
    if mfa is None:
        return
    mfa.is_verified = True
    mfa.updated_at = datetime.now(timezone.utc)
    user.is_mfa_enabled = True
    db.commit()


def disable_mfa(db: Session, user: User) -> None:
    mfa = get_mfa_secret(db, user.id, for_update=True)
    if mfa:
        mfa.is_verified = False
        mfa.secret = ""
        mfa.backup_codes = None
        mfa.last_totp_step = None
        mfa.updated_at = datetime.now(timezone.utc)
    user.is_mfa_enabled = False
    db.commit()


def matching_step(secret: str, token: str) -> int | None:
    cleaned = token.strip().replace(" ", "")
    if not cleaned.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // 30
    for step in (current - 1, current, current + 1):
        if totp.verify(cleaned, for_time=step * 30, valid_window=0):
            return step
    return None


def consume_totp(mfa: MFASecret, token: str) -> bool:
    secret = decrypt_secret(mfa.secret)
    if not secret:
        return False
    step = matching_step(secret, token)
    if step is None or (mfa.last_totp_step is not None and step <= mfa.last_totp_step):
        return False
    mfa.last_totp_step = step
    return True


def consume_backup_code(mfa: MFASecret, code: str) -> bool:
    if not mfa.backup_codes:
        return False
    try:
        hashes = json.loads(mfa.backup_codes)
    except json.JSONDecodeError:
        return False
    for stored in list(hashes):
        if isinstance(stored, str) and backup_codes_match(code, stored):
            hashes.remove(stored)
            mfa.backup_codes = json.dumps(hashes) if hashes else None
            mfa.updated_at = datetime.now(timezone.utc)
            return True
    return False
