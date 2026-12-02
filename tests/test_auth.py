"""Authentication and authorization tests."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event

from app.database import get_db
from app.main import app, limiter
from app.models import RefreshToken, User
from app.schemas import ChangePasswordRequest
from app.security import (
    ALGORITHM,
    JWT_AUDIENCE,
    JWT_ISSUER,
    SECRET_KEY,
    get_current_user,
)


def register_payload(email="user@example.com", password="StrongPass1"):
    return {"full_name": "Test User", "email": email, "password": password}


def test_register_success_and_password_is_hashed(client):
    response = client.post("/auth/register", json=register_payload())

    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "user@example.com"
    assert body["role"] == "engineer"
    assert body["is_active"] is True
    assert "password" not in body
    assert "password_hash" not in body


def test_register_rejects_duplicate_email_case_insensitively(client):
    assert client.post("/auth/register", json=register_payload("User@Example.com")).status_code == 201
    response = client.post("/auth/register", json=register_payload("user@example.com"))
    assert response.status_code == 409


@pytest.mark.parametrize(
    "payload",
    [
        {"full_name": "Test User", "email": "not-an-email", "password": "StrongPass1"},
        {"full_name": "Test User", "email": "user@example.com", "password": "weakpass"},
        {"full_name": "Test User", "email": "user@example.com", "password": "NoNumberPass"},
        {"full_name": "Test User", "email": "user@example.com", "password": "nouppercase1"},
        {"full_name": "Test User", "email": "user@example.com", "password": "Short1"},
        {"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1", "role": "admin"},
    ],
)
def test_register_validation_errors(client, payload):
    assert client.post("/auth/register", json=payload).status_code == 422


def test_login_returns_one_hour_jwt_with_required_claims(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    response = client.post(
        "/auth/login",
        json={"email": "USER@example.com", "password": "StrongPass1"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    claims = jwt.decode(
        body["access_token"],
        SECRET_KEY,
        algorithms=[ALGORITHM],
        audience=JWT_AUDIENCE,
        issuer=JWT_ISSUER,
    )
    assert claims["sub"] == "1"
    assert claims["role"] == "engineer"
    assert claims["typ"] == "access"
    assert claims["iss"] == JWT_ISSUER
    assert claims["aud"] == JWT_AUDIENCE
    assert claims["jti"]
    expires_in = claims["exp"] - claims["iat"]
    assert 3590 <= expires_in <= 3610


def test_login_uses_generic_401_for_wrong_password_and_unknown_email(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    wrong_password = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "WrongPass1"}
    )
    unknown_email = client.post(
        "/auth/login", json={"email": "missing@example.com", "password": "WrongPass1"}
    )

    assert wrong_password.status_code == 401
    assert unknown_email.status_code == 401
    assert wrong_password.json()["detail"] == unknown_email.json()["detail"]


def test_login_rejects_inactive_account(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        user.is_active = False
        db.commit()
    finally:
        db.close()

    response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert response.status_code == 403


def test_get_current_user_returns_authenticated_user(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    token = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()["access_token"]

    db = next(app.dependency_overrides[get_db]())
    try:
        user = get_current_user(
            credentials=type("Credentials", (), {"scheme": "Bearer", "credentials": token})(),
            db=db,
        )
        assert user.email == "user@example.com"
        assert user.role == "engineer"
    finally:
        db.close()


def test_get_current_user_rejects_invalid_and_expired_tokens(client):
    db = next(app.dependency_overrides[get_db]())
    try:
        invalid_credentials = type(
            "Credentials", (), {"scheme": "Bearer", "credentials": "not-a-token"}
        )()
        with pytest.raises(Exception) as invalid_error:
            get_current_user(credentials=invalid_credentials, db=db)
        assert getattr(invalid_error.value, "status_code", None) == 401

        expired = jwt.encode(
            {
                "sub": "1",
                "role": "engineer",
                "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
            },
            SECRET_KEY,
            algorithm=ALGORITHM,
        )
        expired_credentials = type(
            "Credentials", (), {"scheme": "Bearer", "credentials": expired}
        )()
        with pytest.raises(Exception) as expired_error:
            get_current_user(credentials=expired_credentials, db=db)
        assert getattr(expired_error.value, "status_code", None) == 401
    finally:
        db.close()


@pytest.mark.parametrize("claim_name", ["iss", "aud", "typ"])
def test_get_current_user_rejects_tokens_with_wrong_security_claims(client, claim_name):
    db = next(app.dependency_overrides[get_db]())
    try:
        claims = {
            "sub": "1",
            "role": "engineer",
            "typ": "access",
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": datetime.now(timezone.utc),
            "nbf": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        }
        claims[claim_name] = "wrong-value"
        token = jwt.encode(claims, SECRET_KEY, algorithm=ALGORITHM)
        credentials = type("Credentials", (), {"scheme": "Bearer", "credentials": token})()

        with pytest.raises(Exception) as error:
            get_current_user(credentials=credentials, db=db)
        assert getattr(error.value, "status_code", None) == 401
    finally:
        db.close()


def test_auth_responses_include_security_headers(client):
    response = client.post("/auth/login", json={"email": "missing@example.com", "password": "WrongPass1"})

    assert response.status_code == 401
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


class _FakeRedis:
    """Small deterministic Redis substitute for account/IP lockout tests."""

    def __init__(self):
        self.values = {}
        self.expirations = {}

    def _purge(self, key):
        import time

        expiry = self.expirations.get(key)
        if expiry is not None and expiry <= time.monotonic():
            self.values.pop(key, None)
            self.expirations.pop(key, None)

    def incr(self, key):
        self._purge(key)
        value = int(self.values.get(key, 0)) + 1
        self.values[key] = value
        return value

    def expire(self, key, seconds):
        import time

        self.expirations[key] = time.monotonic() + seconds
        return True

    def set(self, key, value, ex=None):
        import time

        self.values[key] = value
        if ex is not None:
            self.expirations[key] = time.monotonic() + ex
        return True

    def get(self, key):
        self._purge(key)
        return self.values.get(key)

    def delete(self, *keys):
        deleted = 0
        for key in keys:
            deleted += int(key in self.values)
            self.values.pop(key, None)
            self.expirations.pop(key, None)
        return deleted

    def ttl(self, key):
        import time

        self._purge(key)
        if key not in self.values:
            return -2
        if key not in self.expirations:
            return -1
        return max(0, int(self.expirations[key] - time.monotonic()))


def test_failed_logins_lock_offending_ip_not_entire_account(client, monkeypatch):
    from app.services import auth_service

    fake_redis = _FakeRedis()
    monkeypatch.setattr(auth_service, "_get_redis_client", lambda: fake_redis)
    assert client.post("/auth/register", json=register_payload()).status_code == 201

    attacker = TestClient(app, client=("198.51.100.10", 43210))
    payload = {"email": "user@example.com", "password": "WrongPass1"}
    for _ in range(5):
        assert attacker.post("/auth/login", json=payload).status_code == 401

    # The offending source IP is blocked, but requests from another IP remain usable.
    assert attacker.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).status_code == 401

    legitimate_client = TestClient(app, client=("198.51.100.11", 43211))
    legitimate = legitimate_client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert legitimate.status_code == 200

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        assert user.failed_login_attempts == 0
        assert user.locked_until is None
        failure_key = auth_service._ip_failure_key(user.id, "198.51.100.10")
        lockout_key = auth_service._ip_lockout_key(user.id, "198.51.100.10")
        assert fake_redis.get(failure_key) == 5
        assert fake_redis.get(lockout_key) == "1"
    finally:
        db.close()


def test_ip_lockout_escalates_per_source_ip_and_stays_bounded(client, monkeypatch):
    from app.services import auth_service

    fake_redis = _FakeRedis()
    monkeypatch.setattr(auth_service, "_get_redis_client", lambda: fake_redis)
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    attacker = TestClient(app, client=("198.51.100.30", 43210))
    payload = {"email": "user@example.com", "password": "WrongPass1"}

    for _ in range(5):
        assert attacker.post("/auth/login", json=payload).status_code == 401

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        lockout_key = auth_service._ip_lockout_key(user.id, "198.51.100.30")
        assert 295 <= fake_redis.ttl(lockout_key) <= 300
    finally:
        db.close()

    # Simulate expiry of the first 5-minute block; the next failure advances
    # the same IP's escalation to 15 minutes, without touching user.locked_until.
    fake_redis.values.pop(lockout_key, None)
    fake_redis.expirations.pop(lockout_key, None)
    assert attacker.post("/auth/login", json=payload).status_code == 401
    assert 895 <= fake_redis.ttl(lockout_key) <= 900

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        assert user.locked_until is None
    finally:
        db.close()

def test_ip_lockout_escalation_caps_at_sixty_minutes(monkeypatch):
    from app.services import auth_service

    fake_redis = _FakeRedis()
    monkeypatch.setattr(auth_service, "_get_redis_client", lambda: fake_redis)
    lockout_key = auth_service._ip_lockout_key(123, "198.51.100.31")
    expected_minutes = [5, 15, 30, 60, 60, 60]

    for attempt, expected in enumerate(expected_minutes, start=1):
        auth_service._apply_ip_lockout(123, "198.51.100.31")
        assert expected * 60 - 1 <= fake_redis.ttl(lockout_key) <= expected * 60
        assert fake_redis.get(lockout_key) == "1"
        assert fake_redis.get(
            f"auth:lockout_count:user:123:ip:198.51.100.31"
        ) == attempt


def test_requests_during_ip_lockout_do_not_extend_the_lock(client, monkeypatch):
    from app.services import auth_service

    fake_redis = _FakeRedis()
    monkeypatch.setattr(auth_service, "_get_redis_client", lambda: fake_redis)
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    attacker = TestClient(app, client=("198.51.100.20", 43210))

    for _ in range(5):
        assert attacker.post(
            "/auth/login", json={"email": "user@example.com", "password": "WrongPass1"}
        ).status_code == 401

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        lockout_key = auth_service._ip_lockout_key(user.id, "198.51.100.20")
        failure_key = auth_service._ip_failure_key(user.id, "198.51.100.20")
        lockout_deadline = fake_redis.expirations[lockout_key]
        assert fake_redis.get(failure_key) == 5
    finally:
        db.close()

    for _ in range(3):
        assert attacker.post(
            "/auth/login", json={"email": "user@example.com", "password": "WrongPass1"}
        ).status_code == 401

    assert fake_redis.get(failure_key) == 5
    assert fake_redis.values[lockout_key] == "1"
    assert fake_redis.expirations[lockout_key] == lockout_deadline


def test_expired_lockout_allows_login_and_resets_counter(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        user.failed_login_attempts = 5
        user.locked_until = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert response.status_code == 200

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        assert user.failed_login_attempts == 0
        assert user.locked_until is None
    finally:
        db.close()


def test_login_rate_limit_returns_429(client):
    limiter.reset()
    payload = {"email": "unknown@example.com", "password": "WrongPass1"}
    responses = [client.post("/auth/login", json=payload) for _ in range(21)]

    assert all(response.status_code == 401 for response in responses[:20])
    assert responses[-1].status_code == 429
    assert responses[-1].json()["detail"] == "Too many requests. Please try again later."
    assert responses[-1].headers["retry-after"] == "60"


def test_refresh_token_rotates_and_old_token_reuse_revokes_session(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    login_response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    refresh_token = login_response.json()["refresh_token"]

    rotated = client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert rotated.status_code == 200
    new_refresh_token = rotated.json()["refresh_token"]
    assert new_refresh_token != refresh_token

    old_reuse = client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert old_reuse.status_code == 401

    revoked_replacement = client.post("/auth/refresh", json={"refresh_token": new_refresh_token})
    assert revoked_replacement.status_code == 401

    db = next(app.dependency_overrides[get_db]())
    try:
        rows = db.query(RefreshToken).all()
        assert len(rows) == 2
        assert all(row.token_hash != refresh_token for row in rows)
        assert all(row.revoked_at is not None for row in rows)
    finally:
        db.close()


def test_logout_revokes_refresh_token(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    tokens = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()

    logout_response = client.post(
        "/auth/logout",
        json={"refresh_token": tokens["refresh_token"]},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert logout_response.status_code == 204
    assert client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_rbac_protects_admin_endpoint(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    access_token = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    assert client.get("/users/me", headers=headers).status_code == 200
    assert client.get("/users/admin", headers=headers).status_code == 403

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        user.role = "admin"
        db.commit()
    finally:
        db.close()

    assert client.get("/users/admin", headers=headers).status_code == 200


# ---------------------------------------------------------------------------
# F-04: MFA challenge invalidation after global session invalidation
# ---------------------------------------------------------------------------

def _enable_mfa_for_user(db, user):
    """Helper: enable MFA for a user directly in the database."""
    from app.mfa.service import store_pending_mfa, mark_mfa_verified, generate_secret, generate_backup_codes
    secret = generate_secret()
    codes = generate_backup_codes()
    store_pending_mfa(db, user, secret, codes)
    mark_mfa_verified(db, user)
    return secret


def test_mfa_challenge_rejected_after_global_invalidation(client):
    """F-04: Old MFA challenge cannot be used after tokens_valid_after advances."""
    assert client.post("/auth/register", json=register_payload()).status_code == 201

    from app.security import create_mfa_challenge
    from app.mfa.service import (
        get_mfa_secret,
        decrypt_secret,
        store_pending_mfa,
        mark_mfa_verified,
        generate_secret,
        generate_backup_codes,
    )
    from app.services.auth_service import complete_mfa_login
    from app.schemas import LoginMfaRequest
    import pyotp
    from datetime import datetime, timezone
    import time as _time

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        secret = generate_secret()
        codes = generate_backup_codes()
        store_pending_mfa(db, user, secret, codes)
        mark_mfa_verified(db, user)

        # MFA challenge #1 issued (before global invalidation)
        old_mfa_token = create_mfa_challenge(1)

        # Capture challenge #1's issue time and set tokens_valid_after to it.
        # Any challenge issued at or before this time is invalidated.
        from app.security import decode_token
        payload = decode_token(old_mfa_token)
        challenge_iat_1 = payload["iat"]
        user.tokens_valid_after = datetime.fromtimestamp(challenge_iat_1, tz=timezone.utc)
        db.commit()

        # Generate a valid TOTP code for challenge #1
        mfa = get_mfa_secret(db, 1)
        code1 = pyotp.TOTP(decrypt_secret(mfa.secret)).now()

        # Old challenge (issued at/before tokens_valid_after) must be rejected
        with pytest.raises(Exception) as exc:
            complete_mfa_login(
                db=db,
                data=LoginMfaRequest(mfa_token=old_mfa_token, code=code1),
            )
        assert getattr(exc.value, "status_code", None) == 401

        # Wait for the system clock to advance past the invalidation boundary
        _time.sleep(1.5)

        # MFA challenge #2 issued (after tokens_valid_after)
        new_mfa_token = create_mfa_challenge(1)

        # Fresh code for the new challenge
        mfa = get_mfa_secret(db, 1)
        code2 = pyotp.TOTP(decrypt_secret(mfa.secret)).now()

        # New challenge (issued after tokens_valid_after) must work
        result = complete_mfa_login(
            db=db,
            data=LoginMfaRequest(mfa_token=new_mfa_token, code=code2),
        )
        assert result.access_token is not None
    finally:
        db.close()


def test_mfa_challenge_rejected_after_password_change(client):
    """F-04: Old MFA challenge cannot be used after password change."""
    assert client.post("/auth/register", json=register_payload()).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        _enable_mfa_for_user(db, user)
    finally:
        db.close()

    # Login: MFA challenge issued
    login_response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert login_response.status_code == 200
    old_mfa_token = login_response.json()["mfa_token"]

    # Complete MFA to obtain an access token
    from app.mfa.service import get_mfa_secret, decrypt_secret
    import pyotp

    db = next(app.dependency_overrides[get_db]())
    try:
        mfa = get_mfa_secret(db, 1)
        totp = pyotp.TOTP(decrypt_secret(mfa.secret))
        code = totp.now()
    finally:
        db.close()

    complete_response = client.post(
        "/auth/login/mfa", json={"mfa_token": old_mfa_token, "code": code}
    )
    assert complete_response.status_code == 200
    access_token = complete_response.json()["access_token"]

    # Change password (invalidates all sessions via tokens_valid_after)
    headers = {"Authorization": f"Bearer {access_token}"}
    change_response = client.post(
        "/auth/change-password",
        json={"current_password": "StrongPass1", "new_password": "NewStrongPass1"},
        headers=headers,
    )
    assert change_response.status_code == 204

    # Try the old MFA challenge - must be rejected (tokens_valid_after was advanced by password change)
    db = next(app.dependency_overrides[get_db]())
    try:
        mfa = get_mfa_secret(db, 1)
        totp = pyotp.TOTP(decrypt_secret(mfa.secret))
        old_code = totp.now()
    finally:
        db.close()

    old_challenge_response = client.post(
        "/auth/login/mfa", json={"mfa_token": old_mfa_token, "code": old_code}
    )
    assert old_challenge_response.status_code == 401


# ---------------------------------------------------------------------------
# F-05: Logout invalidates access token
# ---------------------------------------------------------------------------

def test_logout_invalidates_access_token(client):
    """F-05: Logging out invalidates the corresponding access token."""
    assert client.post("/auth/register", json=register_payload()).status_code == 201

    login_response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert login_response.status_code == 200
    tokens = login_response.json()
    access_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]

    # Access token works before logout
    headers = {"Authorization": f"Bearer {access_token}"}
    me_before = client.get("/users/me", headers=headers)
    assert me_before.status_code == 200

    # Logout with both access and refresh tokens
    logout_response = client.post(
        "/auth/logout",
        json={"refresh_token": refresh_token},
        headers=headers,
    )
    assert logout_response.status_code == 204

    # Access token must be rejected after logout
    me_after = client.get("/users/me", headers=headers)
    assert me_after.status_code == 401

    # Refresh token must be rejected after logout
    refresh_after = client.post(
        "/auth/refresh", json={"refresh_token": refresh_token}
    )
    assert refresh_after.status_code == 401


def test_logout_requires_access_token_and_does_not_revoke_refresh_alone(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    tokens = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()

    rejected = client.post(
        "/auth/logout", json={"refresh_token": tokens["refresh_token"]}
    )
    assert rejected.status_code == 401

    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.get("/users/me", headers=headers).status_code == 200
    assert client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    ).status_code == 200


def test_logout_cannot_revoke_another_users_refresh_token(client):
    assert client.post("/auth/register", json=register_payload()).status_code == 201
    assert client.post(
        "/auth/register", json=register_payload("other@example.com")
    ).status_code == 201
    first = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()
    second = client.post(
        "/auth/login", json={"email": "other@example.com", "password": "StrongPass1"}
    ).json()

    response = client.post(
        "/auth/logout",
        json={"refresh_token": second["refresh_token"]},
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )
    assert response.status_code == 401
    assert client.post(
        "/auth/refresh", json={"refresh_token": second["refresh_token"]}
    ).status_code == 200


# ---------------------------------------------------------------------------
# F-06: Refresh-token reuse invalidates access tokens
# ---------------------------------------------------------------------------

def test_refresh_token_reuse_invalidates_access_tokens(client):
    """F-06: Refresh-token reuse invalidates outstanding access tokens."""
    assert client.post("/auth/register", json=register_payload()).status_code == 201

    login_response = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    )
    assert login_response.status_code == 200
    tokens = login_response.json()
    access_token_1 = tokens["access_token"]
    refresh_token_1 = tokens["refresh_token"]

    # Rotate the refresh token
    rotated = client.post("/auth/refresh", json={"refresh_token": refresh_token_1})
    assert rotated.status_code == 200
    tokens_2 = rotated.json()
    access_token_2 = tokens_2["access_token"]
    refresh_token_2 = tokens_2["refresh_token"]

    # Both access tokens work before reuse detection
    headers_1 = {"Authorization": f"Bearer {access_token_1}"}
    headers_2 = {"Authorization": f"Bearer {access_token_2}"}
    assert client.get("/users/me", headers=headers_1).status_code == 200
    assert client.get("/users/me", headers=headers_2).status_code == 200

    # Replay the previously rotated refresh token (reuse)
    reuse_response = client.post("/auth/refresh", json={"refresh_token": refresh_token_1})
    assert reuse_response.status_code == 401

    # Both access tokens must now be rejected
    assert client.get("/users/me", headers=headers_1).status_code == 401
    assert client.get("/users/me", headers=headers_2).status_code == 401

    # The replacement refresh token must also be revoked
    reuse_response_2 = client.post("/auth/refresh", json={"refresh_token": refresh_token_2})
    assert reuse_response_2.status_code == 401


# ---------------------------------------------------------------------------
# F-09: Metrics endpoint authentication
# ---------------------------------------------------------------------------

def test_metrics_requires_authentication(client, monkeypatch):
    """F-09: /metrics rejects requests without valid credentials."""
    from app.config import settings as _settings

    _settings.METRICS_TOKEN = "test-metrics-token-12345"
    _settings.ENVIRONMENT = "production"

    # Missing credentials
    response = client.get("/metrics")
    assert response.status_code == 401

    # Invalid credentials
    response = client.get("/metrics", headers={"X-Metrics-Token": "wrong-token"})
    assert response.status_code == 401

    # Valid credentials via X-Metrics-Token
    response = client.get("/metrics", headers={"X-Metrics-Token": "test-metrics-token-12345"})
    assert response.status_code == 200

    # Valid credentials via Authorization: Bearer
    response = client.get(
        "/metrics", headers={"Authorization": "Bearer test-metrics-token-12345"}
    )
    assert response.status_code == 200


def test_metrics_denied_in_production_without_token(client, monkeypatch):
    """F-09: /metrics returns 503 in production when METRICS_TOKEN is not configured."""
    from app.config import settings as _settings

    _settings.METRICS_TOKEN = ""
    _settings.ENVIRONMENT = "production"

    response = client.get("/metrics")
    assert response.status_code == 503




# ---------------------------------------------------------------------------
# Password change: credential update and session invalidation are atomic
# ---------------------------------------------------------------------------

def test_password_change_updates_password_and_revokes_sessions_in_one_commit(client, monkeypatch):
    from app.services import auth_service

    assert client.post("/auth/register", json=register_payload()).status_code == 201
    tokens = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()

    db = next(app.dependency_overrides[get_db]())
    commit_count = {"value": 0}
    monkeypatch.setattr(auth_service, "record_audit", lambda *args, **kwargs: None)
    def count_commit(_session):
        commit_count["value"] += 1

    event.listen(db, "after_commit", count_commit)
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        auth_service.change_password(
            db,
            user,
            ChangePasswordRequest(
                current_password="StrongPass1",
                new_password="NewStrongPass2",
            ),
        )
        assert commit_count["value"] == 1
        assert user.tokens_valid_after is not None
        rows = db.query(RefreshToken).filter(RefreshToken.user_id == user.id).all()
        assert rows and all(row.revoked_at is not None for row in rows)
    finally:
        event.remove(db, "after_commit", count_commit)
        db.close()

    old_headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.get("/users/me", headers=old_headers).status_code == 401
    assert client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    ).status_code == 401
    assert client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).status_code == 401
    assert client.post(
        "/auth/login", json={"email": "user@example.com", "password": "NewStrongPass2"}
    ).status_code == 200


def test_password_change_commit_failure_rolls_back_password_and_sessions(client, monkeypatch):
    """A failed commit must leave the old password and sessions intact."""
    from app.services import auth_service
    from app.security import verify_password_for_timing

    assert client.post("/auth/register", json=register_payload()).status_code == 201
    tokens = client.post(
        "/auth/login", json={"email": "user@example.com", "password": "StrongPass1"}
    ).json()

    db = next(app.dependency_overrides[get_db]())
    monkeypatch.setattr(auth_service, "record_audit", lambda *args, **kwargs: None)
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()
        original_commit = db.commit

        def fail_commit():
            raise RuntimeError("simulated database commit failure")

        monkeypatch.setattr(db, "commit", fail_commit)
        with pytest.raises(RuntimeError, match="simulated database commit failure"):
            auth_service.change_password(
                db,
                user,
                ChangePasswordRequest(
                    current_password="StrongPass1",
                    new_password="NewStrongPass2",
                ),
            )
        monkeypatch.setattr(db, "commit", original_commit)
    finally:
        db.close()

    verification_db = next(app.dependency_overrides[get_db]())
    try:
        user = verification_db.query(User).filter(User.email == "user@example.com").one()
        assert user.tokens_valid_after is None
        assert verify_password_for_timing("StrongPass1", user.password_hash)
        assert not verify_password_for_timing("NewStrongPass2", user.password_hash)
        rows = verification_db.query(RefreshToken).filter(RefreshToken.user_id == user.id).all()
        assert rows and all(row.revoked_at is None for row in rows)
    finally:
        verification_db.close()

    # The original access and refresh tokens remain valid after a failed transaction.
    assert client.get(
        "/users/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    ).status_code == 200
    assert client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    ).status_code == 200
