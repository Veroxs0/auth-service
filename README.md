# Auth Service

A production-oriented FastAPI authentication service with SQLAlchemy, JWT access tokens, rotated opaque refresh tokens, database-backed RBAC, MFA/TOTP, per-IP login-abuse controls, rate limiting, audit logging, Prometheus metrics, Alembic migrations, Docker, and automated tests.

## Features

- Email registration and login with bcrypt password hashing.
- Short-lived JWT access tokens with issuer, audience, type, and expiry validation.
- Hashed opaque refresh tokens with rotation, reuse detection, revocation, and session limits.
- Database-backed roles and current-user authorization checks.
- TOTP MFA with encrypted secrets, hashed backup codes, replay protection, and password reauthentication when disabling MFA.
- Bounded failed-login telemetry with progressive Redis-backed per-account/per-IP throttling; one source IP cannot globally lock an account.
- Redis-backed rate limiting for production; in-memory limiting is supported only for local development.
- Security headers, trusted-host validation, audit logs, authenticated operational endpoints, and Prometheus metrics.
- Instrumented HTTP/authentication/MFA/refresh-token outcomes, database-derived active-session gauges, Redis connection state, Grafana dashboards, and Prometheus alert rules.

## API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Basic service health check |
| GET | `/db-health` | Database health; requires `X-Metrics-Token` |
| GET | `/metrics` | Prometheus metrics; requires `X-Metrics-Token` or Bearer metrics token |
| POST | `/auth/register` | Register a user |
| POST | `/auth/login` | Login and issue an access/refresh token pair |
| POST | `/auth/refresh` | Rotate a refresh token |
| POST | `/auth/logout` | Revoke the authenticated access token and matching refresh token (Bearer access token required) |
| POST | `/auth/logout-all` | Revoke all sessions for the authenticated user |
| POST | `/auth/change-password` | Change password and invalidate sessions atomically |
| GET | `/users/me` | Return the authenticated user |
| GET | `/users/admin` | Example role-protected endpoint |
| POST | `/mfa/setup` | Start MFA setup |
| POST | `/mfa/verify` | Verify and enable MFA |
| POST | `/mfa/disable` | Disable MFA after token and password reauthentication |
| GET | `/mfa/status` | Return MFA status |

## Local development

The project targets Python 3.11–3.13. On Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload
```

On Linux or macOS:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

The development defaults use SQLite and `memory://` rate limiting. Do not use those defaults for a multi-worker or internet-facing deployment.

## Configuration and secrets

Copy `.env.example` to `.env` and replace every placeholder before deployment. In production, provide:

- A unique `JWT_SECRET_KEY` of at least 32 characters.
- A separate `MFA_ENCRYPTION_KEY` used to encrypt TOTP secrets.
- A random `METRICS_TOKEN` of at least 16 characters.
- Explicit `ALLOWED_HOSTS`; wildcard hosts are rejected.
- A PostgreSQL `DATABASE_URL` and a Redis `RATE_LIMIT_STORAGE_URI`.
- Non-default PostgreSQL and Grafana credentials when using Compose.

Never commit `.env`, database files, private keys, or production credentials.

## Database migrations

Production startup runs Alembic migrations before serving traffic. The initial reviewed migration is in `migrations/versions/20261201_0001_initial_auth_schema.py`.

Run migrations manually:

```bash
alembic upgrade head
alembic current
```

For an existing database created by an older version, take a backup and review the migration before using `alembic stamp` or upgrading. Do not use `Base.metadata.create_all()` as a production schema migration strategy.

## Docker Compose

Create a real `.env` from `.env.example`, set strong PostgreSQL and Grafana passwords, and provide the production application secrets. Then run:

```bash
docker compose config
docker compose build --pull
docker compose up -d
docker compose logs -f auth-service
```

Only the application port is published by the supplied Compose file. PostgreSQL, Redis, Prometheus, and Grafana remain on the internal Compose network unless you explicitly add an authenticated reverse proxy or a controlled port mapping.

## Testing and security checks

```bash
pytest -q
pytest -q --cov=app --cov-report=term-missing
python -m compileall app migrations tests
python -m pip install bandit pip-audit
bandit -r app -lll
pip-audit -r requirements.txt
```

The CI workflow runs Python 3.11, 3.12, and 3.13 against PostgreSQL and Redis service containers. It blocks on Bandit and pip-audit failures, validates Prometheus configuration/rules and Grafana dashboard JSON, and builds the Docker image only after tests and security scans pass.

## Monitoring and alerting

Prometheus scrapes the authenticated `/metrics` endpoint every 15 seconds. Grafana provisions the `Auth Service — Security & Operations` dashboard automatically. The dashboard covers HTTP request rate and latency, authentication outcomes, MFA operations, refresh-token reuse, enabled users, users with active refresh sessions, active refresh sessions, Redis connection state, per-IP lockouts, and database-metrics freshness.

See [`docs/monitoring.md`](docs/monitoring.md) for metric definitions, alert rules, thresholds, failure semantics, operational verification, and alert-notification limitations.

## Operational notes

Use TLS termination at a trusted reverse proxy, set `TRUST_PROXY_HEADERS=true` only when that proxy is correctly normalizing forwarding headers, and keep access logs free of passwords, tokens, MFA secrets, and backup codes. Protect `X-Metrics-Token` as a secret and rotate it if exposed. Prometheus alert rules are evaluated locally; external notifications require a separately configured Alertmanager receiver.
