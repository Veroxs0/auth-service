"""Business logic for authentication, sessions, and password changes."""

from datetime import datetime, timedelta, timezone
from threading import Lock
from time import monotonic

import jwt
from fastapi import HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.rate_limit import rate_limit_key
from app.config import settings
from app.logging_config import get_security_logger
from app.mfa.service import consume_backup_code, consume_totp, get_mfa_secret, is_mfa_enabled
from app.models import RefreshToken, RevokedAccessToken, User
from app.monitoring.metrics import (
    record_authentication_attempt,
    record_ip_lockout,
    record_mfa_operation,
    record_refresh_token_operation,
    set_redis_connection_status,
)
from app.schemas import ChangePasswordRequest, LoginMfaRequest, RefreshRequest, RegisterRequest, TokenResponse
from app.security import (
    REFRESH_TOKEN_EXPIRE_DAYS,
    _as_utc,
    _claim_datetime,
    create_access_token,
    create_mfa_challenge,
    decode_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    is_user_locked,
    revoke_access_jti,
    verify_password_for_timing,
)
from app.services.audit_service import record_audit

security_logger = get_security_logger()
MAX_FAILED_LOGIN_ATTEMPTS = 5
MAX_LOCKOUT_MINUTES = 60
PROGRESSIVE_LOCKOUT_STEPS = [5, 15, 30, 60]  # per-IP lockout minutes, capped
IP_FAILURE_THRESHOLD = 5
IP_FAILURE_WINDOW_SECONDS = 3600
LOCKOUT_ESCALATION_WINDOW_SECONDS = 86400
INVALID_CREDENTIALS = "Invalid email or password"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _generic_unauthorized() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS)


def _get_client_ip(request: Request | None) -> str | None:
    """Return the client identity using the same trusted-proxy rules as rate limiting."""
    if request is None:
        return None
    client_ip = rate_limit_key(request)
    return client_ip if client_ip and client_ip != "unknown" else None


REDIS_CLIENT_RETRY_SECONDS = 5.0
_redis_client = None
_redis_retry_after = 0.0
_redis_client_lock = Lock()


def _get_redis_client():
    """Lazily create a Redis client, retrying after temporary outages.

    Failed connection attempts are not cached permanently. A short cooldown
    prevents every login request from repeatedly paying the connection timeout
    while Redis is unavailable, while allowing recovery without a process restart.
    """
    global _redis_client, _redis_retry_after
    if _redis_client is not None:
        return _redis_client

    if monotonic() < _redis_retry_after:
        return None

    # Avoid a connection storm when multiple request threads notice recovery at
    # the same time. Re-check state after acquiring the lock.
    with _redis_client_lock:
        if _redis_client is not None:
            return _redis_client
        now = monotonic()
        if now < _redis_retry_after:
            return None

        try:
            import redis as _redis

            client = _redis.Redis.from_url(
                settings.RATE_LIMIT_STORAGE_URI,
                socket_timeout=2,
                socket_connect_timeout=2,
            )
            client.ping()
        except Exception:
            set_redis_connection_status(False)
            _redis_retry_after = monotonic() + REDIS_CLIENT_RETRY_SECONDS
            security_logger.warning(
                "ip_lockout_redis_unavailable_retry_scheduled",
                extra={"retry_in_seconds": REDIS_CLIENT_RETRY_SECONDS},
            )
            return None

        _redis_client = client
        _redis_retry_after = 0.0
        set_redis_connection_status(True)
        return _redis_client


def _mark_redis_unavailable() -> None:
    """Invalidate a cached client after an operation failure and schedule retry."""
    global _redis_client, _redis_retry_after
    with _redis_client_lock:
        _redis_client = None
        _redis_retry_after = monotonic() + REDIS_CLIENT_RETRY_SECONDS
    set_redis_connection_status(False)


def _ip_failure_key(user_id: int, ip: str) -> str:
    return f"auth:failures:user:{user_id}:ip:{ip}"


def _ip_lockout_key(user_id: int, ip: str) -> str:
    return f"auth:lockout:user:{user_id}:ip:{ip}"


def _is_ip_locked(user_id: int, ip: str | None) -> bool:
    """Return whether this client IP is temporarily blocked for this account."""
    if ip is None:
        return False
    client = _get_redis_client()
    if client is None:
        return False  # The shared endpoint limiter remains the fallback control.
    try:
        return client.get(_ip_lockout_key(user_id, ip)) is not None
    except Exception:
        _mark_redis_unavailable()
        security_logger.exception("ip_lockout_lookup_failed", extra={"user_id": user_id})
        return False


def _record_ip_failure(user_id: int, ip: str | None) -> int:
    """Record a per-account/per-IP failure in a fixed Redis time window."""
    if ip is None:
        return 0
    client = _get_redis_client()
    if client is None:
        return 0
    key = _ip_failure_key(user_id, ip)
    try:
        count = int(client.incr(key))
        if count == 1:
            client.expire(key, IP_FAILURE_WINDOW_SECONDS)
        return count
    except Exception:
        _mark_redis_unavailable()
        security_logger.exception("ip_failure_record_failed", extra={"user_id": user_id})
        return 0


def _apply_ip_lockout(user_id: int, ip: str | None) -> None:
    """Apply a progressive lockout to the offending IP, never to the whole account."""
    if ip is None:
        return
    client = _get_redis_client()
    if client is None:
        return
    lockout_count_key = f"auth:lockout_count:user:{user_id}:ip:{ip}"
    try:
        lockout_count = int(client.incr(lockout_count_key))
        if lockout_count == 1:
            client.expire(lockout_count_key, LOCKOUT_ESCALATION_WINDOW_SECONDS)
        step_index = min(lockout_count - 1, len(PROGRESSIVE_LOCKOUT_STEPS) - 1)
        lockout_minutes = min(PROGRESSIVE_LOCKOUT_STEPS[step_index], MAX_LOCKOUT_MINUTES)
        client.set(_ip_lockout_key(user_id, ip), "1", ex=lockout_minutes * 60)
        record_ip_lockout("applied")
        security_logger.warning(
            "account_ip_locked_progressive",
            extra={
                "user_id": user_id,
                "lockout_count": lockout_count,
                "lockout_minutes": lockout_minutes,
                "ip": ip,
            },
        )
    except Exception:
        _mark_redis_unavailable()
        record_ip_lockout("failed")
        security_logger.exception("ip_lockout_apply_failed", extra={"user_id": user_id})


def _clear_ip_failures(user_id: int, ip: str | None) -> None:
    """Clear the successful client's current failure window and active IP lock."""
    if ip is None:
        return
    client = _get_redis_client()
    if client is None:
        return
    try:
        client.delete(_ip_failure_key(user_id, ip), _ip_lockout_key(user_id, ip))
    except Exception:
        _mark_redis_unavailable()
        security_logger.exception("ip_failure_clear_failed", extra={"user_id": user_id})


def _record_failed_attempt(db: Session, user: User, request: Request | None = None) -> None:
    # Keep the database counter bounded for operational visibility, but do not
    # globally lock the account: that lets an attacker deny service to every IP.
    user.failed_login_attempts = min(
        (user.failed_login_attempts or 0) + 1, MAX_FAILED_LOGIN_ATTEMPTS
    )
    ip = _get_client_ip(request)
    ip_failures = _record_ip_failure(user.id, ip)
    if ip_failures >= IP_FAILURE_THRESHOLD:
        _apply_ip_lockout(user.id, ip)
    db.commit()


def _clear_failures(user: User) -> None:
    user.failed_login_attempts = 0
    # Preserve an existing legacy lock timestamp; it may have been set by an
    # older release. Expired legacy locks are cleared after a successful login.
    if user.locked_until is not None and not is_user_locked(user):
        user.locked_until = None


def register_user(db: Session, data: RegisterRequest, request: Request | None = None) -> User:
    email = str(data.email).lower().strip()
    if db.query(User).filter(User.email == email).first() is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already exists")

    user = User(
        full_name=data.full_name.strip(),
        email=email,
        password_hash=hash_password(data.password),
        role="engineer",
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already exists")
    record_audit(db, action="registration_success", user_id=user.id, actor_email=email, request=request)
    return user


def authenticate_user(db: Session, email: str, password: str, request: Request | None = None) -> TokenResponse:
    normalized = email.lower().strip()
    user = db.query(User).filter(User.email == normalized).first()
    password_ok = verify_password_for_timing(password, user.password_hash if user else None)
    client_ip = _get_client_ip(request)
    if user is not None and (_is_ip_locked(user.id, client_ip) or is_user_locked(user)):
        # A blocked client is rejected without extending its own lockout or
        # affecting legitimate clients using different source IP addresses.
        record_authentication_attempt("password", "blocked")
        raise _generic_unauthorized()
    if user is None or not password_ok:
        if user is not None:
            _record_failed_attempt(db, user, request)
            record_audit(db, action="login_failed", user_id=user.id, actor_email=normalized, request=request)
        record_authentication_attempt("password", "failure")
        raise _generic_unauthorized()

    if not user.is_active:
        record_authentication_attempt("password", "blocked")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is inactive")
    if is_user_locked(user):
        record_authentication_attempt("password", "blocked")
        raise _generic_unauthorized()
    if is_mfa_enabled(db, user.id):
        record_authentication_attempt("password", "mfa_required")
        return TokenResponse(mfa_required=True, mfa_token=create_mfa_challenge(user.id))

    _clear_failures(user)
    db.commit()
    _clear_ip_failures(user.id, client_ip)
    record_audit(db, action="login_success", user_id=user.id, actor_email=normalized, request=request)
    token_pair = issue_token_pair(db, user)
    record_authentication_attempt("password", "success")
    return token_pair


def complete_mfa_login(db: Session, data: LoginMfaRequest, request: Request | None = None) -> TokenResponse:
    unauthorized = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA token")
    try:
        payload = decode_token(data.mfa_token)
        if payload.get("typ") != "mfa":
            raise jwt.InvalidTokenError("wrong type")
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, TypeError, ValueError, KeyError):
        record_mfa_operation("login", "failure")
        record_authentication_attempt("mfa", "failure")
        raise unauthorized

    if db.query(RevokedAccessToken).filter(RevokedAccessToken.jti == payload["jti"]).first():
        record_mfa_operation("login", "failure")
        record_authentication_attempt("mfa", "failure")
        raise unauthorized
    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active or is_user_locked(user) or not is_mfa_enabled(db, user.id):
        record_mfa_operation("login", "failure")
        record_authentication_attempt("mfa", "failure")
        raise unauthorized
    client_ip = _get_client_ip(request)
    if _is_ip_locked(user.id, client_ip):
        record_mfa_operation("login", "failure")
        record_authentication_attempt("mfa", "blocked")
        raise unauthorized

    # Reject MFA challenges issued before any global session invalidation event
    # (logout-all, password change, etc.) so old challenges cannot be reused
    # after tokens_valid_after has been advanced.
    challenge_iat = _claim_datetime(payload["iat"])
    if user.tokens_valid_after is not None and challenge_iat <= _as_utc(user.tokens_valid_after):
        record_mfa_operation("login", "failure")
        record_authentication_attempt("mfa", "failure")
        raise unauthorized

    mfa = get_mfa_secret(db, user.id, for_update=True)
    if mfa is None or not (consume_totp(mfa, data.code) or consume_backup_code(mfa, data.code)):
        _record_failed_attempt(db, user, request)
        record_mfa_operation("login", "failure")
        record_authentication_attempt("mfa", "failure")
        raise unauthorized

    revoke_access_jti(db, user_id=user.id, jti=payload["jti"], expires_at=payload.get("exp"), reason="mfa_consumed")
    _clear_failures(user)
    db.commit()
    _clear_ip_failures(user.id, client_ip)
    record_audit(db, action="login_mfa_success", user_id=user.id, actor_email=user.email, request=request)
    token_pair = issue_token_pair(db, user)
    record_mfa_operation("login", "success")
    record_authentication_attempt("mfa", "success")
    return token_pair


def issue_token_pair(db: Session, user: User) -> TokenResponse:
    issued_at = utc_now()
    if user.tokens_valid_after is not None and issued_at <= as_utc(user.tokens_valid_after):
        issued_at = as_utc(user.tokens_valid_after) + timedelta(seconds=1)
    refresh_token = generate_refresh_token()
    db.add(RefreshToken(token_hash=hash_refresh_token(refresh_token), user_id=user.id, expires_at=issued_at + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS), created_at=issued_at))
    db.commit()
    _enforce_session_limit(db, user.id)
    return TokenResponse(access_token=create_access_token(user.id, user.role, issued_at=issued_at), refresh_token=refresh_token)


def _enforce_session_limit(db: Session, user_id: int) -> None:
    now = utc_now()
    active = db.query(RefreshToken).filter(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None), RefreshToken.expires_at > now).order_by(RefreshToken.created_at.asc(), RefreshToken.id.asc()).all()
    overflow = len(active) - settings.MAX_ACTIVE_SESSIONS
    if overflow > 0:
        for row in active[:overflow]:
            row.revoked_at = now
        db.commit()


def refresh_access_token(db: Session, data: RefreshRequest, request: Request | None = None) -> TokenResponse:
    presented_hash = hash_refresh_token(data.refresh_token)
    stored = db.query(RefreshToken).filter(RefreshToken.token_hash == presented_hash).with_for_update().first()
    if stored is None:
        record_refresh_token_operation("invalid")
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    now = utc_now()
    if stored.revoked_at is not None:
        user = db.query(User).filter(User.id == stored.user_id).first()
        if user is not None:
            user.tokens_valid_after = now
        db.query(RefreshToken).filter(RefreshToken.user_id == stored.user_id, RefreshToken.revoked_at.is_(None)).update({RefreshToken.revoked_at: now}, synchronize_session=False)
        db.commit()
        record_audit(db, action="refresh_reuse", user_id=stored.user_id, request=request)
        record_refresh_token_operation("reuse_detected")
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    if as_utc(stored.expires_at) <= now:
        stored.revoked_at = now
        db.commit()
        record_refresh_token_operation("expired")
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    user = db.query(User).filter(User.id == stored.user_id).first()
    if user is None or not user.is_active or is_user_locked(user):
        stored.revoked_at = now
        db.commit()
        record_refresh_token_operation("rejected")
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    new_refresh_token = generate_refresh_token()
    new_hash = hash_refresh_token(new_refresh_token)
    stored.revoked_at = now
    stored.replaced_by_hash = new_hash
    db.add(RefreshToken(token_hash=new_hash, user_id=user.id, expires_at=now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS), created_at=now))
    db.commit()
    record_refresh_token_operation("success")
    return TokenResponse(access_token=create_access_token(user.id, user.role), refresh_token=new_refresh_token)


def logout_user(
    db: Session,
    data: RefreshRequest,
    access_token: str,
    authenticated_user_id: int,
    request: Request | None = None,
) -> None:
    """Revoke the authenticated access token and its matching refresh token."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        claims = decode_token(access_token)
        if claims.get("typ") != "access" or int(claims["sub"]) != authenticated_user_id:
            raise unauthorized
    except (jwt.PyJWTError, TypeError, ValueError, KeyError):
        raise unauthorized

    stored = (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == hash_refresh_token(data.refresh_token))
        .first()
    )
    if stored is not None and stored.user_id != authenticated_user_id:
        raise unauthorized

    now = utc_now()
    if stored is not None and stored.revoked_at is None:
        stored.revoked_at = now
    revoke_access_jti(
        db,
        user_id=authenticated_user_id,
        jti=claims["jti"],
        expires_at=claims.get("exp"),
        reason="logout",
    )
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    record_audit(db, action="logout", user_id=authenticated_user_id, request=request)


def _revoke_all_sessions_in_transaction(db: Session, user: User, now: datetime) -> None:
    """Stage global session invalidation; the caller owns the transaction commit."""
    user.tokens_valid_after = now
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None)
    ).update({RefreshToken.revoked_at: now}, synchronize_session=False)


def revoke_all_sessions(db: Session, user: User, request: Request | None = None) -> None:
    now = utc_now()
    _revoke_all_sessions_in_transaction(db, user, now)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    record_audit(db, action="sessions_revoked", user_id=user.id, actor_email=user.email, request=request)


def change_password(
    db: Session,
    user: User,
    data: ChangePasswordRequest,
    request: Request | None = None,
) -> None:
    client_ip = _get_client_ip(request)
    if _is_ip_locked(user.id, client_ip):
        raise HTTPException(status_code=401, detail=INVALID_CREDENTIALS)
    if not verify_password_for_timing(data.current_password, user.password_hash):
        _record_failed_attempt(db, user, request)
        raise HTTPException(status_code=401, detail=INVALID_CREDENTIALS)

    now = utc_now()
    user.password_hash = hash_password(data.new_password)
    _clear_failures(user)
    _revoke_all_sessions_in_transaction(db, user, now)
    # Password replacement and invalidation of every refresh/access session are
    # committed together, so there is no interval with a new password and old sessions.
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    _clear_ip_failures(user.id, client_ip)
    record_audit(db, action="password_changed", user_id=user.id, actor_email=user.email, request=request)
