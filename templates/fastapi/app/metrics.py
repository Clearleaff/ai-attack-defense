from prometheus_client import Counter, Histogram

HTTP_REQUESTS = Counter(
    "app_http_requests_total",
    "Total HTTP requests segmented by route group, method, and status class.",
    ["route_group", "method", "status_class"],
)

AUTH_FAILURES = Counter(
    "app_auth_failures_total",
    "Authentication failures by coarse reason.",
    ["reason"],
)

AUTHZ_DENIALS = Counter(
    "app_authz_denials_total",
    "Server-side authorization and cross-tenant denials.",
    ["resource"],
)

RATE_LIMIT_HITS = Counter(
    "app_rate_limit_hits_total",
    "Requests rejected by rate or quota controls.",
    ["scope"],
)

REQUEST_LATENCY = Histogram(
    "app_request_duration_seconds",
    "HTTP request latency histogram by route group.",
    ["route_group"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)


def classify_route(path: str) -> str:
    if path.startswith("/api/v1/records"):
        return "records"
    if path.startswith("/api/v1/exports"):
        return "exports"
    if path.startswith("/health"):
        return "health"
    if path == "/metrics":
        return "metrics"
    return "other"
