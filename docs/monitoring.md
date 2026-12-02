# Auth Service Monitoring and Alerting

## Overview

The service exposes Prometheus metrics at `GET /metrics`. The endpoint requires the configured `METRICS_TOKEN` (either `X-Metrics-Token` or an `Authorization: Bearer` value). Prometheus reads the token from the read-only credentials file mounted by Docker Compose. Do not publish `/metrics` directly to the public internet.

Prometheus scrapes every 15 seconds and evaluates the rules in `prometheus-alerts.yml` every 30 seconds. Grafana provisions the `Auth Service — Security & Operations` dashboard from `grafana/dashboards/auth-service.json`.

## Metric catalogue

| Metric | Type | Meaning |
| --- | --- | --- |
| `auth_http_requests_total` | Counter | HTTP requests by method, route template, and status code. |
| `auth_http_request_duration_seconds` | Histogram | HTTP request latency by method and route template. |
| `auth_errors_total` | Counter | 4xx/5xx responses from `/auth/*`, `/mfa/*`, and `/users/*` routes only; unrelated health, docs, and metrics errors are not classified as authentication errors. |
| `auth_authentication_attempts_total` | Counter | Password and MFA authentication outcomes (`success`, `failure`, `blocked`, `mfa_required`). |
| `auth_mfa_operations_total` | Counter | MFA setup, verify, login, and disable outcomes (`success` or `failure`). |
| `auth_refresh_token_operations_total` | Counter | Refresh-token outcomes, including `success`, `invalid`, `expired`, `rejected`, and `reuse_detected`. |
| `auth_ip_lockout_events_total` | Counter | Per-account/per-source-IP lockout application outcomes; IP addresses are not labels. |
| `auth_active_users` | Gauge | Unique enabled users with at least one non-revoked, unexpired refresh session at the latest successful database-metrics scrape. This is a session-backed account count, not a count of people actively clicking or connected by WebSocket. |
| `auth_active_refresh_sessions` | Gauge | Non-revoked, unexpired refresh sessions belonging to enabled users. |
| `auth_registered_users` | Gauge | Total user rows in the database. |
| `auth_enabled_users` | Gauge | User rows with `is_active = true`. |
| `auth_redis_connection_status` | Gauge | Last observed Redis state: `-1` unknown, `0` unavailable, `1` connected. This is based on actual application Redis connection/operation outcomes, not an independent continuous ping. |
| `auth_redis_connection_failures_total` | Counter | Redis connection or operation failures observed by the application. |
| `auth_database_metrics_collection_errors_total` | Counter | Failures while refreshing database-derived gauges. |
| `auth_database_metrics_last_success_timestamp_seconds` | Gauge | Unix timestamp of the most recent successful database-derived metrics refresh. |

## Collection behavior

The database-derived user/session gauges are refreshed during each authenticated `/metrics` scrape. The query returns aggregate counts only. If PostgreSQL is unavailable, the metrics endpoint still returns process-level metrics, increments `auth_database_metrics_collection_errors_total`, and leaves the last successful gauge values in place. The timestamp and Prometheus stale-data alert make this visible rather than silently presenting stale values as current.

`auth_active_users` deliberately means users with a valid refresh session at the last scrape. It does not prove that a person is currently interacting with the service. Do not describe it as real-time online presence.

Metrics do not include email addresses, user IDs, IP addresses, JWTs, refresh tokens, passwords, TOTP secrets, or backup codes as labels. Keep metric labels bounded; do not add per-user or per-IP labels because they create privacy risk and unbounded cardinality.

## Alert rules

The Prometheus rules currently cover:

- Authentication failure ratio above 30% with a minimum traffic floor.
- Repeated MFA failures.
- Any refresh-token reuse detection (critical).
- Sustained HTTP 5xx rate.
- Sustained p95 request latency above one second.
- Observed Redis unavailability.
- Database metric collection errors and stale database-derived gauges.

These rules are evaluated and appear in the Prometheus Alerts UI. **Alert notifications are not configured yet**: delivery to email, Slack, PagerDuty, or another destination requires Alertmanager and an operator-provided receiver/secret. Do not claim notifications are delivered until that integration is configured and tested.

## Operational verification

After `docker compose up -d`:

1. Confirm the `auth-service` target is `UP` in Prometheus (`/targets`).
2. Confirm `/metrics` returns 401 without a token and 200 with the metrics token.
3. Register a test user and authenticate. Confirm `auth_authentication_attempts_total` changes.
4. Set up, verify, use, and disable MFA in a test account. Confirm `auth_mfa_operations_total` changes for each operation.
5. Obtain a refresh token and rotate it. Confirm `auth_refresh_token_operations_total{result="success"}` increases. Replay the old token in a controlled test environment and confirm `result="reuse_detected"` increases.
6. Confirm `auth_active_users` and `auth_active_refresh_sessions` change after login and logout/refresh revocation, after the next successful metrics scrape.
7. Stop Redis only in a disposable test environment, cause a monitored operation, and confirm Redis status becomes `0`; restart Redis and confirm a successful connection changes it to `1`.
8. Review the Grafana dashboard and Prometheus alert rules. Configure Alertmanager before relying on notifications.

## Security and availability notes

- Keep `METRICS_TOKEN` out of source control and image layers. Mount the Prometheus credentials file read-only.
- Restrict Grafana and Prometheus access to operators; use TLS and an authenticated reverse proxy for remote access.
- Use production PostgreSQL and shared Redis. In-memory rate limiting is development-only.
- A scrape-time database failure does not fail `/metrics`; use the collection-error counter and last-success timestamp to detect it.
- Thresholds in `prometheus-alerts.yml` are initial operational defaults. Tune them against real traffic baselines to avoid alert fatigue.
