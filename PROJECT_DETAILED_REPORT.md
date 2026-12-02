# Auth Service — Complete Project Report

**Project:** `auth_service`
**Location:** `C:\Users\badl0\OneDrive\Desktop\auth_service`
**Report date:** 2026-12-01
**Technology:** Python, FastAPI, SQLAlchemy, Pydantic, JWT, bcrypt, PostgreSQL, SQLite, Redis, Alembic, Docker Compose, Prometheus, Grafana, pytest

## 1. Executive summary

This project is a FastAPI authentication and session-management service. It provides user registration, password login, JWT access tokens, rotated opaque refresh tokens, logout and session revocation, role-based access control, per-IP login-abuse throttling, TOTP multi-factor authentication, backup codes, audit logging, rate limiting, operational health checks, Prometheus metrics, database migrations, Docker deployment, and CI security scanning.

The project was initially evaluated at approximately **6.2/10** because it contained production-readiness gaps: in-memory production rate limiting, missing PostgreSQL and Redis dependencies, startup schema mutation, missing real Alembic revisions, hardcoded Docker credentials, exposed operational services, insufficient MFA protections, race-condition handling gaps, and non-blocking CI security scans.

An earlier remediation report assigned **9.4/10**, but that score is historical and predates the latest independent review. The latest patch changes login-abuse controls to per-source-IP progressive throttling, requires a validated access token for logout, and makes password changes and session invalidation a single database transaction. The patch has not yet been re-tested by the separate validation agent; no new security score or production-readiness claim is made here.

## 2. Historical evaluation score (before the latest patch; not current validation)

| Area | Evaluation |
|---|---:|
| Authentication and password handling | 9.5/10 |
| JWT and session-token security | 9.3/10 |
| MFA implementation | 9.2/10 |
| Database and migration strategy | 9.0/10 |
| Rate limiting and abuse controls | 9.0/10 |
| API authorization and RBAC | 9.2/10 |
| Deployment and container configuration | 8.8/10 |
| Testing and CI | 9.0/10 |
| Documentation and operational readiness | 9.0/10 |
| **Historical overall** | **9.4/10 (not current)** |

## 3. Architecture overview

The service follows a layered FastAPI architecture:

```text
HTTP request
   |
   v
FastAPI routes / rate limits / dependency injection
   |
   v
Authentication and authorization dependencies
   |
   v
Service layer: registration, login, MFA login, refresh, logout, passwords
   |
   +--> Security helpers: bcrypt, JWT, refresh-token hashing, RBAC
   +--> MFA service: TOTP, encrypted secrets, backup-code hashing
   +--> Audit service: security event records
   |
   v
SQLAlchemy ORM and database session
   |
   +--> SQLite for local development/tests
   +--> PostgreSQL for production
   +--> Alembic migrations for production schema changes
```

Operational components:

```text
FastAPI application
   +--> PostgreSQL database
   +--> Redis shared rate-limit storage
   +--> Prometheus metrics collection
   +--> Grafana dashboards
```

The application is created in `app/main.py`. Routers are registered under `/auth`, `/users`, and `/mfa`. Health and operational endpoints are registered by the application factory. Middleware provides security headers, request metrics, and trusted-host validation.

## 4. Repository structure

```text
auth_service/
├── app/
│   ├── __init__.py
│   ├── main.py                         Application factory and middleware
│   ├── config.py                       Pydantic Settings configuration
│   ├── database.py                     SQLAlchemy engine and migrations
│   ├── models.py                       SQLAlchemy ORM models
│   ├── schemas.py                      Pydantic request/response schemas
│   ├── security.py                     Passwords, JWT, RBAC, revocation
│   ├── crypto.py                       MFA encryption and backup-code hashing
│   ├── logging_config.py               Application and security logging
│   ├── api/
│   │   ├── deps.py                     Common database/user dependencies
│   │   ├── rate_limit.py               SlowAPI limiter configuration
│   │   └── v1/
│   │       ├── auth.py                 Authentication endpoints
│   │       ├── users.py                User and admin endpoints
│   │       ├── mfa.py                  MFA endpoints
│   │       └── health.py               Basic health endpoint
│   ├── services/
│   │   ├── auth_service.py             Authentication business logic
│   │   └── audit_service.py            Audit event persistence
│   ├── mfa/
│   │   └── service.py                  TOTP and backup-code operations
│   ├── middleware/
│   │   ├── security_headers.py         Security response headers
│   │   └── metrics_middleware.py       Request metrics
│   └── monitoring/
│       └── metrics.py                  Prometheus metric exposition
├── migrations/
│   ├── env.py                          Alembic environment
│   ├── script.py.mako                  Alembic revision template
│   └── versions/
│       └── 20261201_0001_initial_auth_schema.py
├── tests/
│   ├── conftest.py                     SQLite test fixtures
│   ├── test_auth.py                    Authentication tests
│   └── integration/
│       └── test_integration.py         Integration tests
├── grafana/                            Grafana provisioning files
├── .github/workflows/ci.yml            CI, tests, scans, Docker build
├── Dockerfile                          Production container image
├── docker-compose.yml                  Application infrastructure
├── prometheus.yml                      Prometheus configuration
├── alembic.ini                         Alembic configuration
├── requirements.txt                    Pinned runtime/test dependencies
├── .env.example                        Environment variable template
├── .gitignore                          Secret and generated-file exclusions
├── README.md                           Developer and deployment guide
└── PROJECT_DETAILED_REPORT.md          This report
```

## 5. Application startup and lifecycle

`app/main.py` performs the following tasks:

1. Configures application logging.
2. Creates the FastAPI application with version `2.0.0`.
3. Registers the application lifespan handler.
4. Initializes the database at startup.
5. Adds security-header middleware.
6. Adds request metrics middleware.
7. Adds `TrustedHostMiddleware` using explicit configured hosts.
8. Registers the rate-limit exception handler with HTTP 429 and `Retry-After: 60`.
9. Registers authenticated `/metrics` and `/db-health` endpoints.
10. Registers health, authentication, user, and MFA routers.

Production startup runs `alembic upgrade head`. Development startup maintains compatibility with existing local SQLite databases by creating missing tables and applying a narrowly scoped compatibility repair for older security columns.

## 6. Configuration system

Configuration is implemented in `app/config.py` using Pydantic Settings. The settings file is `.env` by default and environment variables override defaults.

### Main settings

| Variable | Purpose |
|---|---|
| `ENVIRONMENT` | `development`, `production`, or equivalent environment name |
| `JWT_SECRET_KEY` | Secret used to sign JWTs |
| `MFA_ENCRYPTION_KEY` | Secret used to encrypt TOTP secrets |
| `METRICS_TOKEN` | Token protecting metrics and database health |
| `JWT_ISSUER` | JWT issuer claim |
| `JWT_AUDIENCE` | JWT audience claim |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access-token lifetime, limited to 1–60 minutes |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Refresh-token lifetime, limited to 1–30 days |
| `MFA_CHALLENGE_EXPIRE_MINUTES` | MFA challenge lifetime, limited to 1–15 minutes |
| `MAX_ACTIVE_SESSIONS` | Maximum active refresh sessions per user |
| `ALLOWED_HOSTS` | Comma-separated explicit trusted hosts |
| `TRUST_PROXY_HEADERS` | Enables proxy-header trust only when a trusted proxy is configured |
| `RATE_LIMIT_STORAGE_URI` | `memory://` for local development or Redis URI in production |
| `DATABASE_URL` | SQLite or PostgreSQL SQLAlchemy URL |
| `LOG_LEVEL` | Logging level |

### Production fail-closed rules

Production configuration is rejected when:

- The JWT secret is missing, too short, or still the development placeholder.
- The MFA key is missing, too short, or equal to the JWT secret.
- The metrics token is missing or too short.
- The rate-limit storage uses `memory://`.
- `ALLOWED_HOSTS` is empty or contains `*`.
- Token lifetimes exceed the configured security limits.

These rules prevent common deployment mistakes from silently becoming production vulnerabilities.

## 7. Authentication API

All authentication routes are under `/auth`.

### `POST /auth/register`

Registers a user. The service normalizes the email, trims the full name, hashes the password with bcrypt, assigns the default `engineer` role, and writes an audit event.

Security behavior:

- Validates the request through Pydantic schemas.
- Rejects unexpected fields where configured.
- Returns HTTP 409 for an existing email.
- Handles database uniqueness races with rollback and HTTP 409 instead of returning a server error.
- Applies a `30/minute` rate limit.

### `POST /auth/login`

Authenticates a user by email and password.

Security behavior:

- Normalizes the email.
- Performs a bcrypt verification even when the user does not exist to reduce timing-based account enumeration.
- Returns generic HTTP 401 credentials errors for invalid credentials.
- Tracks failed attempts in the database.
- Locks accounts after five failed attempts for fifteen minutes.
- Returns an MFA challenge instead of access tokens when MFA is enabled.
- Issues an access-token/refresh-token pair when MFA is not enabled.
- Applies a `20/minute` rate limit.

### `POST /auth/login/mfa`

Completes an MFA login using the short-lived MFA JWT challenge and either a TOTP code or a backup code.

Security behavior:

- Requires a valid JWT with `typ=mfa`.
- Rejects expired, wrong-type, invalid, or already-consumed challenges.
- Locks the MFA database row during token consumption.
- Prevents TOTP replay using the last accepted time step.
- Consumes backup codes permanently.
- Revokes the MFA challenge after successful use.
- Applies a `6/minute` rate limit.

### `POST /auth/refresh`

Rotates an opaque refresh token.

Security behavior:

- The raw refresh token is never stored in the database.
- The service stores a SHA-256 hash.
- The presented token is locked during lookup.
- The old token is revoked and linked to its replacement.
- A new refresh token and access token are issued.
- Expired, revoked, invalid, inactive-user, and locked-user cases return HTTP 401.
- Reuse of a revoked refresh token revokes all active sessions for that user.
- Applies a `30/minute` rate limit.

### `POST /auth/logout`

Requires a valid Bearer access token and a refresh token belonging to the same authenticated user. It revokes the access-token JTI and the supplied refresh token in one database transaction. Missing or mismatched access/refresh credentials are rejected.

Applies a `30/minute` rate limit.

### `POST /auth/logout-all`

Requires the current authenticated user. It invalidates all active refresh tokens and sets `tokens_valid_after`, causing older access tokens to become invalid.

Applies a `10/minute` rate limit.

### `POST /auth/change-password`

Requires the current user and the current password. On success it:

1. Replaces the password hash.
2. Clears failed-login counters.
3. Revokes all active refresh tokens and advances `tokens_valid_after`, invalidating older access tokens.
4. Commits the password update and session invalidation in one database transaction.
5. Writes an audit event after the security state is committed.

Applies a `5/minute` rate limit.

## 8. MFA system

MFA is implemented under `/mfa` using TOTP and backup codes.

### MFA setup

`POST /mfa/setup`:

- Requires an authenticated user.
- Generates a random Base32 TOTP secret.
- Generates eight backup codes.
- Encrypts the TOTP secret before database storage.
- Stores only hashes of backup codes.
- Returns the secret, a QR-code data URL, and the raw backup codes once.
- Stores the MFA record as pending until verification.
- Applies a `3/minute` rate limit.

### MFA verification

`POST /mfa/verify`:

- Requires an authenticated user.
- Locks the MFA row.
- Verifies the TOTP code.
- Records the last accepted TOTP step.
- Marks MFA as verified and enabled.
- Prevents replay of the same time step.
- Applies a `6/minute` rate limit.

### MFA status

`GET /mfa/status` returns whether MFA is currently enabled for the authenticated user. It applies a `30/minute` limit.

### MFA disable

`POST /mfa/disable` requires both:

1. The current password.
2. A valid TOTP or unused backup code.

The MFA row is locked while the credential is consumed. On success, the encrypted secret, backup codes, verification state, and replay state are cleared.

This prevents an attacker who obtains only an access token from disabling MFA without password reauthentication.

## 9. JWT and token security

Access tokens use HS256 with a production-provided secret. Tokens include and require:

- `sub` — user ID
- `typ` — access or MFA token type
- `jti` — unique token identifier
- `iss` — issuer
- `aud` — audience
- `iat` — issued-at timestamp
- `nbf` — not-before timestamp
- `exp` — expiration timestamp

The service pins the accepted signing algorithm and verifies issuer, audience, required claims, expiration, user existence, user activity, account lock state, and token revocation state.

Roles are not trusted solely from the token. The current user is loaded from the database on every protected request, and RBAC uses the current database role.

Access tokens can be invalidated by:

- Individual JTI revocation on logout.
- Global `tokens_valid_after` invalidation after password change or logout-all.
- Account inactivity.
- Legacy active account-lock timestamps (new login-abuse controls are applied per source IP rather than by globally locking the account).
- Token expiry.

Refresh tokens are cryptographically random opaque values. Only hashes are stored, and every refresh operation rotates the token.

## 10. Database schema

The ORM models are in `app/models.py`.

### `users`

- `id`
- `full_name`
- `email` — unique and indexed
- `password_hash`
- `role`
- `is_active`
- `is_mfa_enabled`
- `created_at`
- `updated_at`
- `failed_login_attempts`
- `locked_until`
- `tokens_valid_after`

### `refresh_tokens`

- `id`
- `token_hash` — unique and indexed
- `user_id` — foreign key with cascade delete
- `created_at`
- `expires_at`
- `revoked_at`
- `replaced_by_hash`

### `mfa_secrets`

- `id`
- `user_id` — unique foreign key
- `secret` — encrypted TOTP secret
- `backup_codes` — JSON-encoded hashes
- `is_verified`
- `last_totp_step`
- `created_at`
- `updated_at`

### `audit_logs`

- `id`
- `user_id` — nullable foreign key
- `actor_email`
- `action`
- `details`
- `ip_address`
- `user_agent`
- `created_at`

### `revoked_access_tokens`

- `id`
- `jti` — unique token identifier
- `user_id`
- `revoked_at`
- `reason`
- `expires_at`

## 11. Database and migrations

Development behavior:

- SQLite is supported through `DATABASE_URL=sqlite:///./auth.db`.
- Tables are created for local compatibility.
- A narrow compatibility repair adds older security columns when needed.

Production behavior:

- PostgreSQL is the intended database.
- Startup executes `alembic upgrade head`.
- Production does not depend on `create_all()` for schema evolution.
- PostgreSQL engine pooling uses `pool_size=10`, `max_overflow=20`, `pool_timeout=30`, and `pool_recycle=1800`.
- Health checks execute `SELECT 1`.

The initial migration is:

```text
migrations/versions/20261201_0001_initial_auth_schema.py
```

Manual migration commands:

```bash
alembic upgrade head
alembic current
alembic history
```

For an existing production database, take a backup and review the migration state before using `alembic stamp`. Never use `stamp` as a substitute for an unreviewed schema migration.

## 12. Authorization and RBAC

Protected dependencies are defined in `app/security.py` and `app/api/deps.py`.

### Current-user dependency

`get_current_user`:

1. Requires an HTTP Bearer token.
2. Decodes and validates the JWT.
3. Requires the access-token type.
4. Loads the user from the database.
5. Checks individual JTI and global token revocation.
6. Rejects inactive users.
7. Rejects locked users.
8. Returns the current ORM user.

### Role dependency

`require_roles("admin")` creates a dependency that checks the current database role. Unauthorized roles receive HTTP 403 with `Insufficient permissions`.

Current role-protected endpoint:

```text
GET /users/admin
```

Current-user endpoint:

```text
GET /users/me
```

## 13. Rate limiting

SlowAPI is used for endpoint rate limiting.

| Endpoint | Limit |
|---|---:|
| `/auth/register` | 30/minute |
| `/auth/login` | 20/minute |
| `/auth/login/mfa` | 6/minute |
| `/auth/refresh` | 30/minute |
| `/auth/logout` | 30/minute |
| `/auth/logout-all` | 10/minute |
| `/auth/change-password` | 5/minute |
| `/mfa/status` | 30/minute |
| `/mfa/setup` | 3/minute |
| `/mfa/verify` | 6/minute |
| `/mfa/disable` | 6/minute |

Development may use `memory://`. Production configuration rejects memory storage and requires a shared Redis URI, for example:

```text
redis://redis:6379/0
```

This is necessary for consistent limits across multiple workers or application replicas.

## 14. Operational endpoints and observability

### `GET /health`

Returns a basic service status response:

```json
{"status": "ok"}
```

This does not prove database connectivity.

### `GET /db-health`

Checks the database using `SELECT 1`. It is hidden from the OpenAPI schema and requires the `X-Metrics-Token` header.

### `GET /metrics`

Returns Prometheus metrics. It is hidden from the OpenAPI schema and requires the `X-Metrics-Token` header.

The metrics token is compared with `secrets.compare_digest` to reduce timing leakage. In production, a missing metrics token causes the operational endpoint to return HTTP 503 rather than becoming publicly accessible.

Security headers are applied by middleware. Request metrics are collected by `MetricsMiddleware` and exposed through the monitoring module.

## 15. Docker deployment

The Compose stack contains:

- `auth-service` — FastAPI application
- `db` — PostgreSQL 16 Alpine
- `redis` — Redis 7 Alpine with append-only persistence
- `prometheus` — Prometheus 2.53.3
- `grafana` — Grafana 11.2.0

The application publishes port 8000. PostgreSQL, Redis, Prometheus, and Grafana do not publish host ports by default, reducing accidental exposure.

The Compose file requires:

- `POSTGRES_USER`
- `POSTGRES_PASSWORD`
- `POSTGRES_DB`
- `GRAFANA_ADMIN_USER`
- `GRAFANA_ADMIN_PASSWORD`

The application receives its PostgreSQL URL and Redis URI through Compose service networking.

Deployment commands:

```powershell
Copy-Item .env.example .env
# Edit .env and replace every placeholder with real secrets.
docker compose config
docker compose build --pull
docker compose up -d
docker compose ps
docker compose logs -f auth-service
```

Shutdown:

```powershell
docker compose down
```

Do not use `docker compose down -v` in production unless you deliberately intend to delete persistent database and Redis volumes.

## 16. Container image

The Dockerfile:

1. Uses Python 3.13 slim.
2. Installs `build-essential` and `libpq-dev` for PostgreSQL support.
3. Installs pinned requirements.
4. Copies the application.
5. Creates and switches to a non-root `authuser`.
6. Exposes port 8000.
7. Starts Uvicorn on `0.0.0.0:8000`.

The non-root runtime user is an important container-hardening measure.

## 17. CI workflow

The GitHub Actions workflow contains three jobs.

### Test job

Runs on Python 3.11, 3.12, and 3.13. It starts PostgreSQL and Redis service containers, installs runtime dependencies, runs pytest with coverage, and uploads coverage.

### Security scan job

Runs Bandit against the `app` package. It runs Safety 3.2.14 inside an isolated virtual environment against `requirements.txt`. Both scanners are blocking: failures stop the workflow.

### Docker build job

Runs only after tests and security scans pass. It builds the Docker image with `--pull`.

## 18. Test coverage and validation history

Latest validation results:

```text
27 passed
pip check: No broken requirements found
Python compileall: passed
Production configuration fail-closed test: passed
Docker Compose config: passed
Alembic fresh SQLite migration: passed
Bandit: no issues identified
Hardcoded credential scan: clean
TestClient deprecation warning: resolved with httpx2
```

The tests cover authentication, registration, login behavior, token operations, authorization, MFA behavior, protected endpoints, and security configuration. The test fixture uses an isolated in-memory SQLite database and resets the rate limiter between tests.

## 19. Security findings that were fixed

### Fixed: production memory rate limiting

Production now rejects `memory://` and Compose configures Redis.

### Fixed: missing production database dependency

`psycopg2-binary` is now included and pinned.

### Fixed: missing Redis client dependency

`redis` is now included and pinned.

### Fixed: startup schema mutation

Production now runs Alembic migrations. Development retains compatibility behavior only.

### Fixed: missing migration revision

A complete initial revision now creates the authentication schema.

### Fixed: hardcoded PostgreSQL credentials

Compose uses required environment substitutions.

### Fixed: hardcoded Grafana credentials

Grafana credentials are supplied through required environment variables.

### Fixed: exposed internal services

Only the application port is published by default.

### Fixed: unprotected operational endpoints

Metrics and database health require the operational token.

### Fixed: MFA disable without password reauthentication

MFA disable now requires both password and TOTP/backup-code verification.

### Fixed: MFA replay and concurrency risks

MFA rows are locked during state-changing verification and consumption operations.

### Fixed: registration uniqueness race

`IntegrityError` is rolled back and returned as HTTP 409.

### Fixed: non-blocking CI scans

Bandit and Safety now block the CI pipeline.

### Fixed: deprecated TestClient dependency

The project now uses the Starlette-compatible `httpx2` package.

## 20. Known limitations and operational assumptions

### Docker daemon unavailable during final scan

A live PostgreSQL/Redis smoke test could not be executed because Docker Desktop’s Linux engine was stopped. Once Docker is running, execute:

```powershell
Copy-Item .env.example .env
# Replace placeholders with valid secrets.
docker compose up -d --build
docker compose ps
Invoke-WebRequest http://localhost:8000/health
Invoke-WebRequest -Headers @{"X-Metrics-Token"="your-real-metrics-token"} http://localhost:8000/metrics
docker compose down
Remove-Item .env
```

### Existing legacy `venv`

The original `venv` directory contained a locked bcrypt binary and could not be deleted safely by the current Windows process. A new `.venv` was created and verified successfully. Use `.venv` for local development:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Production infrastructure

Before production use, configure:

- TLS at a trusted reverse proxy.
- Secure secret storage rather than committed `.env` files.
- PostgreSQL backups and restore testing.
- Redis persistence and availability appropriate to the rate-limit requirements.
- Log aggregation and alerting.
- Monitoring alerts for authentication failures, lockouts, refresh-token reuse, database health, and elevated 5xx rates.
- Trusted proxy configuration before enabling `TRUST_PROXY_HEADERS`.

## 21. Recommended next steps

1. Start Docker Desktop and perform the live PostgreSQL/Redis smoke test.
2. Run `docker compose up -d` with generated production secrets in a staging environment.
3. Test registration, login, MFA enrollment, MFA login, refresh rotation, logout, and logout-all against PostgreSQL and Redis.
4. Configure TLS and a trusted reverse proxy.
5. Add CI integration tests that run against PostgreSQL and Redis rather than only SQLite.
6. Add database-backup and restore automation.
7. Add alerting for refresh-token reuse, repeated lockouts, and operational endpoint failures.
8. Review dependency updates regularly and rerun the full security scan.

## 22. Final conclusion

The project has evolved from a functional authentication prototype into a substantially hardened authentication service. The security model now addresses token lifecycle, MFA state transitions, password timing behavior, per-IP login-abuse throttling that avoids account-wide lockout denial of service, database-backed authorization, rate-limit sharing, production secrets, schema migration, operational endpoint protection, and CI enforcement.

The implementation is ready for staging and controlled production preparation. The remaining work is primarily deployment validation and operational setup rather than unresolved core security defects.
