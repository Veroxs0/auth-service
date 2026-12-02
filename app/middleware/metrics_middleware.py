"""Middleware for HTTP request, latency, and authentication-error metrics."""

import time

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.monitoring.metrics import (
    AUTH_ERRORS_TOTAL,
    HTTP_REQUESTS_TOTAL,
    HTTP_REQUEST_DURATION_SECONDS,
)

_AUTH_ROUTE_PREFIXES = ("/auth/", "/mfa/", "/users/")


def is_auth_related_endpoint(endpoint: str) -> bool:
    """Return True only for route families whose failures are auth-related."""
    return endpoint.startswith(_AUTH_ROUTE_PREFIXES)


class MetricsMiddleware(BaseHTTPMiddleware):
    """Collect bounded HTTP metrics and classify auth errors accurately."""

    async def dispatch(self, request: Request, call_next):
        method = request.method
        started = time.perf_counter()
        status_code = "500"

        try:
            response: Response = await call_next(request)
            status_code = str(response.status_code)
            return response
        finally:
            duration = time.perf_counter() - started
            route = request.scope.get("route")
            endpoint = getattr(route, "path", None) or "unmatched"

            HTTP_REQUESTS_TOTAL.labels(
                method=method,
                endpoint=endpoint,
                status_code=status_code,
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(
                method=method,
                endpoint=endpoint,
            ).observe(duration)

            # Do not misclassify unrelated 404s, health checks, or metrics
            # endpoint failures as authentication errors.
            if int(status_code) >= 400 and is_auth_related_endpoint(endpoint):
                AUTH_ERRORS_TOTAL.labels(
                    error_type=f"http_{status_code}",
                    endpoint=endpoint,
                ).inc()
