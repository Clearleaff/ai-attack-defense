from __future__ import annotations

import json
import logging
import re
import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Any

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

SENSITIVE_KEYS = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "token", "password", "secret"}
)
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/=]+", re.IGNORECASE)


def redact_value(key: str, val: Any) -> Any:
    if key.casefold() in SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(val, str):
        return BEARER_RE.sub(r"\1[REDACTED]", val)
    if isinstance(val, dict):
        return {k: redact_value(k, v) for k, v in val.items()}
    return val


class StructuredSecurityFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact_value("msg", record.getMessage()),
        }
        extra = getattr(record, "security_fields", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                payload[k] = redact_value(k, v)
        return json.dumps(payload, separators=(",", ":"))


class SlidingWindowLimiter:
    """Thread-safe in-memory per-account and per-organization sliding-window quota."""

    def __init__(self, user_limit: int = 30, org_limit: int = 60, window_sec: float = 60.0) -> None:
        self.user_limit = user_limit
        self.org_limit = org_limit
        self.window_sec = window_sec
        self._user_hits: dict[str, deque[float]] = defaultdict(deque)
        self._org_hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def _consume(self, bucket: deque[float], limit: int, now: float) -> bool:
        cutoff = now - self.window_sec
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True

    def allow(self, user_id: str, tenant_id: str) -> tuple[bool, str]:
        now = time.monotonic()
        with self._lock:
            if not self._consume(self._user_hits[user_id], self.user_limit, now):
                return False, "account"
            if not self._consume(self._org_hits[tenant_id], self.org_limit, now):
                return False, "organization"
        return True, ""

    def reset(self) -> None:
        with self._lock:
            self._user_hits.clear()
            self._org_hits.clear()


class IdempotencyStore:
    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], dict[str, Any]] = {}
        self._lock = Lock()

    def get(self, tenant_id: str, key: str) -> dict[str, Any] | None:
        with self._lock:
            return self._entries.get((tenant_id, key))

    def put(self, tenant_id: str, key: str, result: dict[str, Any]) -> None:
        with self._lock:
            self._entries[(tenant_id, key)] = result


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, max_bytes: int = 262_144) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                if int(cl) > self.max_bytes:
                    return JSONResponse({"error": "payload_too_large"}, status_code=413)
            except ValueError:
                return JSONResponse({"error": "invalid_content_length"}, status_code=400)
        body = await request.body()
        if len(body) > self.max_bytes:
            return JSONResponse({"error": "payload_too_large"}, status_code=413)
        return await call_next(request)


class CorrelationAndTelemetryMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, logger: logging.Logger) -> None:
        super().__init__(app)
        self.logger = logger

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        from .metrics import HTTP_REQUESTS, REQUEST_LATENCY, classify_route

        raw_cid = request.headers.get("x-correlation-id", "")
        corr_id = raw_cid if re.fullmatch(r"[A-Za-z0-9._-]{8,64}", raw_cid) else str(uuid.uuid4())
        request.state.correlation_id = corr_id

        route_group = classify_route(request.url.path)
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start

        response.headers["X-Correlation-ID"] = corr_id
        status_class = f"{response.status_code // 100}xx"
        HTTP_REQUESTS.labels(route_group=route_group, method=request.method, status_class=status_class).inc()
        REQUEST_LATENCY.labels(route_group=route_group).observe(elapsed)

        principal = getattr(request.state, "principal", None)
        self.logger.info(
            "http_access",
            extra={
                "security_fields": {
                    "corr_id": corr_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "tenant_id": getattr(principal, "tenant_id", "anonymous"),
                    "authorization": request.headers.get("authorization", ""),
                }
            },
        )
        return response
