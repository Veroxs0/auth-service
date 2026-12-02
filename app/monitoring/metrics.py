"""مقاييس Prometheus لمراقبة خدمة المصادقة."""

from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

# عداد طلبات HTTP
HTTP_REQUESTS_TOTAL = Counter(
    "auth_http_requests_total",
    "إجمالي طلبات HTTP",
    ["method", "endpoint", "status_code"],
)

# عداد أخطاء المصادقة
AUTH_ERRORS_TOTAL = Counter(
    "auth_errors_total",
    "إجمالي أخطاء المصادقة",
    ["error_type", "endpoint"],
)

# عداد عمليات MFA
MFA_OPERATIONS_TOTAL = Counter(
    "auth_mfa_operations_total",
    "إجمالي عمليات MFA",
    ["operation", "result"],
)

# مقياس زمن استجابة الطلبات
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "auth_http_request_duration_seconds",
    "زمن استجابة طلبات HTTP بالثواني",
    ["method", "endpoint"],
)

# مقياس عدد المستخدمين النشطين
ACTIVE_USERS = Gauge(
    "auth_active_users",
    "عدد المستخدمين النشطين",
)


def get_metrics() -> str:
    """إرجاع جميع المقاييس بصيغة Prometheus."""
    return generate_latest()


def get_metrics_content_type() -> str:
    """إرجاع نوع محتوى مقاييس Prometheus."""
    return CONTENT_TYPE_LATEST
