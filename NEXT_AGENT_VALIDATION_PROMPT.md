# Agent Instructions — Test the Auth Service Patch (Do Not Modify Source)

You are the QA/security validation agent for this Auth Service archive.

The project contains a focused patch for F-08 (per-IP lockout / account-lockout DoS), F-05 (strict logout credential validation), and atomic password-change/session invalidation.

## Strict rules

1. **Do not edit, refactor, format, or otherwise modify any project source, test, configuration, dependency, or documentation file.**
2. Do not stage, commit, or push changes.
3. Do not claim a test passed unless you executed it and observed its result.
4. If a test fails, report the exact command, failure output, and likely cause. Do not silently fix the code.
5. Do not use a production database, production Redis, or real user credentials. Use disposable test services only.

## 1. Environment and dependency verification

Run:

```bash
python --version
python -m pip install --upgrade "pip>=26.2"
python -m pip install -r requirements.txt
python -m pip check
```

Do not add pip to `requirements.txt`.

## 2. Test discovery and SQLite/default suite

Run:

```bash
pytest --collect-only -q
pytest -q
pytest -q --cov=app --cov-report=term-missing --cov-fail-under=70
```

Report the exact collected count, passed/skipped/failed counts, coverage percentage, and any warnings.

## 3. Focused regression tests

Run the relevant tests explicitly:

```bash
pytest -q tests/test_auth.py -k "failed_logins_lock_offending_ip or ip_lockout_escalates or ip_lockout_escalation_caps or requests_during_ip_lockout or logout or password_change"
pytest -q tests/integration/test_integration.py -k "failed_login or account_failure_counter"
pytest -q tests/test_rate_limit.py tests/test_crypto.py -k "trusted_proxy or forwarded_chain or forwarding or lifespan or legacy_mfa"
```

Verify these behaviors from the actual results:

- Five failed logins from one source IP block that IP but do not globally block the user.
- A different source IP can authenticate to the same account.
- The IP lockout escalates 5 → 15 → 30 → 60 minutes and never exceeds 60 minutes (including repeated escalations after the cap).
- Requests made while the IP is locked do not extend the existing lock.
- `/auth/logout` rejects requests without a valid Bearer access token.
- `/auth/logout` rejects a refresh token belonging to a different user.
- Successful logout invalidates the presented access token and matching refresh token.
- Password change, `tokens_valid_after` advancement, and refresh-token revocation happen in one commit.
- A simulated password-change commit failure rolls back the password/session changes; the old password and original sessions remain valid.
- Trusted forwarding headers are accepted only from configured proxy peers; right-to-left chain handling resolves the first untrusted client IP.
- Entering FastAPI's lifespan with `TestClient` migrates legacy MFA ciphertext before the first request is served.

## 4. PostgreSQL and Redis integration

Use disposable PostgreSQL 16 and Redis 7 services. Example environment values:

```bash
DATABASE_URL="postgresql+psycopg2://authuser:authpass@localhost:5432/authdb"
TEST_DATABASE_URL="postgresql+psycopg2://authuser:authpass@localhost:5432/authdb"
RATE_LIMIT_STORAGE_URI="redis://localhost:6379/0"
```

Run:

```bash
alembic upgrade head
alembic current
pytest -q tests/integration/test_postgres_integration.py
pytest -q --cov=app --cov-fail-under=70
```

Report explicitly whether the test run used actual PostgreSQL and Redis, not SQLite or an in-memory substitute. Do not run against any persistent or production database.

## 5. Container and security checks

When Docker is available, run:

```bash
docker build --pull -t auth-service:patch-test .
docker compose config
docker compose up -d --build
docker compose ps
```

Verify the application health endpoint and inspect the built image/container to confirm:

- The application runs as the configured non-root user.
- `.env`, `.git`, virtual environments, local databases, and real metrics credentials are absent from the image.
- The metrics credentials are mounted at runtime rather than baked into the image.

Then run the available security checks:

```bash
bandit -r app -lll
pip-audit -r requirements.txt
```

Do not report Docker or managed-PostgreSQL verification as passed if those checks were not actually executed.

## 6. Final report format

Return:

1. Exact collected test count.
2. Actual test results and coverage.
3. Focused F-05, F-08, and atomic password-change test results.
4. PostgreSQL and Redis verification results.
5. Docker verification results.
6. Bandit and pip-audit results.
7. Any failures, skipped tests, warnings, or checks not executed.
8. Confirmation that no source files were changed and no commits/pushes were made.

Do not assign a new security score or production-readiness verdict based solely on successful unit tests.


## Additional required check — Redis recovery regression

A follow-up patch replaced the permanent `_redis_client = False` failure sentinel with a 5-second retry cooldown and a lock around connection initialization. Before making any other change:

1. Run `pytest -q tests/test_redis_client.py`.
2. Run the full SQLite suite and the full PostgreSQL + real Redis suite.
3. Verify the new test proves that an initial Redis connection failure is retried after the cooldown and that a successful client is cached.
4. Repeat the real-Redis smoke test for per-IP failure counts, progressive lockout TTLs (300/900/1800/3600 seconds), active-lock non-extension, and cleanup.
5. Do not edit project files unless a test exposes a concrete defect. Report exact commands and outputs.
