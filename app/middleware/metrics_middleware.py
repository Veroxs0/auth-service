"""ميدلوير تتبع مقاييس Prometheus للطلبات."""

import time

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.monitoring.metrics import (
    AUTH_ERRORS_TOTAL,
    HTTP_REQUESTS_TOTAL,
    HTTP_REQUEST_DURATION_SECONDS,
)


class MetricsMiddleware(BaseHTTPMiddleware):
    """تتبع مقاييس طلبات HTTP وأخطاء المصادقة."""

    async def dispatch(self, request: Request, call_next):
        method = request.method

        start_time = time.time()
        response: Response = await call_next(request)
        duration = time.time() - start_time

        route = request.scope.get("route")
        endpoint = getattr(route, "path", None) or "unmatched"
        status_code = str(response.status_code)

        HTTP_REQUESTS_TOTAL.labels(
            method=method,
            endpoint=endpoint,
            status_code=status_code,
        ).inc()

        HTTP_REQUEST_DURATION_SECONDS.labels(
            method=method,
            endpoint=endpoint,
        ).observe(duration)

        if response.status_code >= 400:
            AUTH_ERRORS_TOTAL.labels(
                error_type=f"http_{status_code}",
                endpoint=endpoint,
            ).inc()

        return response
