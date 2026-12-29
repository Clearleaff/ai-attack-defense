from __future__ import annotations

import logging
import os
import uuid
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, ConfigDict, Field, constr

from .auth import AuthenticatedPrincipal, require_principal
from .metrics import AUTHZ_DENIALS, RATE_LIMIT_HITS
from .security import (
    BodySizeLimitMiddleware,
    CorrelationAndTelemetryMiddleware,
    IdempotencyStore,
    SlidingWindowLimiter,
    StructuredSecurityFormatter,
)

# Synthetic fixture records segregated by tenant_id
SYNTHETIC_RECORDS = {
    "rec-101": {
        "record_id": "rec-101",
        "tenant_id": "tenant-alpha",
        "title": "Synthetic Invoice Alpha-101",
        "classification": "internal",
    },
    "rec-202": {
        "record_id": "rec-202",
        "tenant_id": "tenant-beta",
        "title": "Synthetic Payroll Beta-202",
        "classification": "restricted",
    },
}

logger = logging.getLogger("clearleaff.defensive_api")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(StructuredSecurityFormatter())
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

limiter = SlidingWindowLimiter(
    user_limit=int(os.environ.get("USER_RPM_LIMIT", "30")),
    org_limit=int(os.environ.get("ORG_RPM_LIMIT", "60")),
)
idempotency = IdempotencyStore()

app = FastAPI(title="Defensive Security Reference API", docs_url=None, redoc_url=None)

allowed_origins = [
    o.strip()
    for o in os.environ.get("ALLOWED_CORS_ORIGINS", "https://app.example.com").split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Correlation-ID"],
)
app.add_middleware(BodySizeLimitMiddleware, max_bytes=262_144)
app.add_middleware(CorrelationAndTelemetryMiddleware, logger=logger)


class ExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset: constr(pattern=r"^[a-z0-9_-]{3,32}$")
    max_rows: int = Field(ge=1, le=500)


def enforce_account_and_org_quota(
    principal: AuthenticatedPrincipal = Depends(require_principal),
) -> AuthenticatedPrincipal:
    allowed, scope = limiter.allow(principal.user_id, principal.tenant_id)
    if not allowed:
        RATE_LIMIT_HITS.labels(scope=scope).inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"{scope}_rate_limit_exceeded",
        )
    return principal


@app.exception_handler(Exception)
async def safe_unhandled_exception(_, __) -> JSONResponse:
    # Never return Python tracebacks or internal file paths to callers
    return JSONResponse(status_code=500, content={"error": "internal_server_error"})


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/metrics")
def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/api/v1/records")
def list_tenant_records(
    principal: AuthenticatedPrincipal = Depends(enforce_account_and_org_quota),
) -> dict[str, list[dict[str, str]]]:
    items = [r for r in SYNTHETIC_RECORDS.values() if r["tenant_id"] == principal.tenant_id]
    return {"items": items}


@app.get("/api/v1/records/{record_id}")
def get_record(
    record_id: str,
    principal: AuthenticatedPrincipal = Depends(enforce_account_and_org_quota),
) -> dict[str, str]:
    record = SYNTHETIC_RECORDS.get(record_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="record_not_found")
    # Strict object-level + tenant authorization (OWASP API1 BOLA mitigation)
    if record["tenant_id"] != principal.tenant_id:
        AUTHZ_DENIALS.labels(resource="record").inc()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="cross_tenant_denied")
    return record


@app.post("/api/v1/exports", status_code=status.HTTP_201_CREATED)
def create_export(
    body: ExportRequest,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    principal: AuthenticatedPrincipal = Depends(enforce_account_and_org_quota),
) -> dict[str, object]:
    if "exporter" not in principal.roles and "admin" not in principal.roles:
        AUTHZ_DENIALS.labels(resource="export").inc()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="role_denied")
    if not idempotency_key or len(idempotency_key) < 8:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="idempotency_key_required")

    cached = idempotency.get(principal.tenant_id, idempotency_key)
    if cached is not None:
        return {**cached, "replayed": True}

    created = {
        "export_id": f"exp-{uuid.uuid4().hex[:10]}",
        "tenant_id": principal.tenant_id,
        "dataset": body.dataset,
        "max_rows": body.max_rows,
        "replayed": False,
    }
    idempotency.put(principal.tenant_id, idempotency_key, created)
    return created
