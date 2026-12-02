# Auth Service — Focused Security Patch

This patch is limited to the independently identified authentication, session, proxy-validation, and MFA-startup issues; no unrelated features or architecture were changed.

## 1. F-08 — Login lockout denial of service

- Removed account-wide progressive lockout triggered by unauthenticated failures.
- Kept `failed_login_attempts` as a bounded database counter (maximum 5) for operational visibility.
- Added progressive Redis-backed throttling keyed by `(user_id, resolved client IP)`.
- Uses the same trusted-proxy-aware client identity as the existing SlowAPI rate limiter.
- Escalates offending-IP lockouts through 5, 15, 30, and 60 minutes.
- Requests received while an IP lock is active are rejected without incrementing counters or extending the lock.
- Other source IPs can still authenticate to the same account.
- Added positive/negative trusted-proxy tests, including resolution of a multi-hop `X-Forwarded-For` chain.
- A successful login clears the successful source IP's current failure window; escalation history remains within its 24-hour window.

## 2. F-05 — Logout requires and validates both credentials

- `/auth/logout` now requires an authenticated Bearer access token.
- The supplied refresh token must belong to the same user as the authenticated access token.
- The access-token JTI and matching refresh token are revoked in the same database transaction.
- Missing Authorization headers and cross-user refresh-token submissions are rejected.
- Clients must send both `Authorization: Bearer <access_token>` and the refresh-token request body.

## 3. Password-change transaction consistency

- Password replacement, `tokens_valid_after` advancement, and revocation of active refresh tokens are staged in one SQLAlchemy transaction and committed once.
- On commit failure, the transaction is rolled back and the exception is re-raised.
- The audit event is written only after the credential/session state has committed.

## Added/updated regression coverage

- Five failures block only the offending source IP, not the entire account.
- Progressive per-IP lockout durations are bounded, with explicit coverage for 5 → 15 → 30 → 60 → 60 minutes.
- Attempts during an active IP lock do not extend the lock.
- Logout rejects missing access tokens and cross-user refresh tokens.
- Password change invalidates existing access and refresh tokens and is asserted to use one database commit.
- A simulated password-change commit failure verifies rollback preserves the original password and sessions.
- A `TestClient` context-manager test exercises the actual FastAPI lifespan and verifies legacy MFA secrets are encrypted before the app serves its first request.
- Concurrent startup MFA migration now waits on row locks instead of using `SKIP LOCKED`, preventing an instance from starting while a locked plaintext row remains unmigrated.
- Existing logout and integration tests now supply the required Bearer access token.

## Validation status

- Python compilation (`py_compile`) passed for all Python files under `app/`, `tests/`, and `migrations/`.
- The pytest suite has **not** been executed in this editing environment because `slowapi` is not installed here. Run the supplied `NEXT_AGENT_VALIDATION_PROMPT.md` before treating the patch as verified.


## Follow-up: Redis outage recovery

- Fixed the permanent failure sentinel in `app/services/auth_service.py`. A temporary Redis outage no longer disables per-IP abuse tracking for the entire process lifetime.
- Failed connection attempts now use a 5-second retry cooldown, protected by a lock to avoid concurrent connection storms. A healthy client is cached after a successful `PING`.
- Added `tests/test_redis_client.py` to verify failure, cooldown behavior, automatic retry, and healthy-client caching.
- This is a source-level change; run the new test and the complete suite, then repeat the real-Redis smoke test before deployment.
