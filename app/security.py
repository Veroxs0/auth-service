"""Security utilities: password hashing, JWT, RBAC, and token helpers."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.logging_config import get_security_logger
from app.models import RevokedAccessToken, User

security_logger = get_security_logger()

ENVIRONMENT = settings.ENVIRONMENT
SECRET_KEY = settings.JWT_SECRET_KEY

ALGORITHM = "HS256"
JWT_ISSUER = settings.JWT_ISSUER
JWT_AUDIENCE = settings.JWT_AUDIENCE
ACCESS_TOKEN_EXPIRE_MINUTES = settings.ACCESS_TOKEN_EXPIRE_MINUTES
REFRESH_TOKEN_EXPIRE_DAYS = settings.REFRESH_TOKEN_EXPIRE_DAYS
MFA_CHALLENGE_EXPIRE_MINUTES = settings.MFA_CHALLENGE_EXPIRE_MINUTES
bearer_scheme = HTTPBearer(auto_error=False)

_REQUIRED_CLAIMS = ["sub", "typ", "jti", "iss", "aud", "iat", "nbf", "exp"]
_DUMMY_PASSWORD_HASH = bcrypt.hashpw(
    b"timing-equalizer",
    bcrypt.gensalt(),
).decode("utf-8")


def is_user_locked(user: User, now: datetime | None = None) -> bool:
    if user.locked_until is None:
        return False
    current_time = now or datetime.now(timezone.utc)
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > current_time


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def verify_password_for_timing(password: str, password_hash: str | None) -> bool:
    """Always run bcrypt, including when the account does not exist."""
    return verify_password(password, password_hash or _DUMMY_PASSWORD_HASH)


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_refresh_token(refresh_token: str) -> str:
    return hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _claim_datetime(value: datetime | int | float) -> datetime:
    if isinstance(value, datetime):
        return _as_utc(value)
    return datetime.fromtimestamp(int(value), tz=timezone.utc)


def create_access_token(user_id: int, role: str, issued_at: datetime | None = None) -> str:
    now = issued_at or datetime.now(timezone.utc)
    jti = str(uuid4())
    payload = {
        "sub": str(user_id),
        "role": role,
        "typ": "access",
        "jti": jti,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    security_logger.debug(
        "access_token_issued",
        extra={"user_id": user_id, "jti": jti},
    )
    return token


def create_mfa_challenge(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "typ": "mfa",
        "jti": str(uuid4()),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=MFA_CHALLENGE_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    return jwt.decode(
        token,
        SECRET_KEY,
        algorithms=[ALGORITHM],
        audience=JWT_AUDIENCE,
        issuer=JWT_ISSUER,
        options={"require": _REQUIRED_CLAIMS},
    )


def revoke_access_jti(
    db: Session,
    *,
    user_id: int,
    jti: str,
    expires_at: datetime | int | float | None,
    reason: str,
) -> None:
    existing = db.query(RevokedAccessToken).filter(RevokedAccessToken.jti == jti).first()
    if existing is not None:
        return
    expiry = _claim_datetime(expires_at) if expires_at is not None else None
    db.add(
        RevokedAccessToken(
            jti=jti,
            user_id=user_id,
            reason=reason,
            expires_at=expiry,
        )
    )


def access_token_is_revoked(db: Session, payload: dict, user: User) -> bool:
    issued_at = _claim_datetime(payload["iat"])
    if user.tokens_valid_after is not None and issued_at <= _as_utc(user.tokens_valid_after):
        return True
    jti = payload.get("jti")
    if not jti:
        return True
    return (
        db.query(RevokedAccessToken)
        .filter(RevokedAccessToken.jti == jti)
        .first()
        is not None
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None or credentials.scheme.lower() != "bearer":
        security_logger.warning("auth_missing_or_invalid_scheme")
        raise unauthorized

    try:
        payload = decode_token(credentials.credentials)
        if payload.get("typ") != "access":
            security_logger.warning("auth_wrong_token_type")
            raise unauthorized
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, TypeError, ValueError, KeyError) as exc:
        security_logger.warning("auth_jwt_decode_failed", extra={"error": type(exc).__name__})
        raise unauthorized

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        security_logger.warning("auth_user_not_found", extra={"user_id": user_id})
        raise unauthorized
    if access_token_is_revoked(db, payload, user):
        security_logger.warning("auth_token_revoked", extra={"user_id": user_id})
        raise unauthorized
    if not user.is_active:
        security_logger.warning("auth_user_inactive", extra={"user_id": user_id})
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive",
        )
    if is_user_locked(user):
        security_logger.warning("auth_user_locked", extra={"user_id": user_id})
        raise unauthorized

    return user


def require_roles(*allowed_roles: str):
    if not allowed_roles:
        raise ValueError("At least one role is required")

    def role_dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            security_logger.warning(
                "rbac_access_denied",
                extra={
                    "user_id": current_user.id,
                    "role": current_user.role,
                    "required": list(allowed_roles),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return current_user

    return role_dependency


__all__ = [
    "SECRET_KEY",
    "ALGORITHM",
    "JWT_ISSUER",
    "JWT_AUDIENCE",
    "ACCESS_TOKEN_EXPIRE_MINUTES",
    "REFRESH_TOKEN_EXPIRE_DAYS",
    "bearer_scheme",
    "is_user_locked",
    "hash_password",
    "verify_password",
    "verify_password_for_timing",
    "generate_refresh_token",
    "hash_refresh_token",
    "create_access_token",
    "create_mfa_challenge",
    "decode_token",
    "revoke_access_jti",
    "access_token_is_revoked",
    "get_current_user",
    "require_roles",
]
