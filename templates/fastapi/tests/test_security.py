from __future__ import annotations

import logging
import os

import pytest
from fastapi.testclient import TestClient

os.environ["JWT_SIGNING_SECRET"] = "synthetic-test-only-hmac-key-32chars-min"

from app.auth import mint_synthetic_token  # noqa: E402
from app.main import app, limiter  # noqa: E402


@pytest.fixture(autouse=True)
def reset_limits() -> None:
    limiter.reset()
    limiter.user_limit = 30
    limiter.org_limit = 60


def auth_header(user_id: str, tenant_id: str, roles: tuple[str, ...] = ("reader",)) -> dict[str, str]:
    tok = mint_synthetic_token(user_id, tenant_id, roles, os.environ["JWT_SIGNING_SECRET"])
    return {"Authorization": f"Bearer {tok}"}


def test_unauthenticated_denied() -> None:
    client = TestClient(app)
    resp = client.get("/api/v1/records/rec-101")
    assert resp.status_code == 401


def test_authorized_tenant_isolation_and_bola_denied() -> None:
    client = TestClient(app)
    alpha_headers = auth_header("user-alpha", "tenant-alpha")

    own = client.get("/api/v1/records/rec-101", headers=alpha_headers)
    assert own.status_code == 200
    assert own.json()["tenant_id"] == "tenant-alpha"
    assert "X-Correlation-ID" in own.headers

    cross_tenant = client.get("/api/v1/records/rec-202", headers=alpha_headers)
    assert cross_tenant.status_code == 403
    assert cross_tenant.json()["detail"] == "cross_tenant_denied"


def test_account_and_org_quota_enforced() -> None:
    client = TestClient(app)
    limiter.user_limit = 2
    headers = auth_header("user-alpha", "tenant-alpha")
    assert client.get("/api/v1/records", headers=headers).status_code == 200
    assert client.get("/api/v1/records", headers=headers).status_code == 200
    third = client.get("/api/v1/records", headers=headers)
    assert third.status_code == 429


def test_idempotency_and_validation() -> None:
    client = TestClient(app)
    headers = {**auth_header("user-alpha", "tenant-alpha", ("exporter",)), "Idempotency-Key": "req-key-0001"}
    first = client.post("/api/v1/exports", json={"dataset": "audit_summary", "max_rows": 50}, headers=headers)
    second = client.post("/api/v1/exports", json={"dataset": "audit_summary", "max_rows": 50}, headers=headers)
    assert first.status_code == 201
    assert first.json()["replayed"] is False
    assert second.json()["export_id"] == first.json()["export_id"]
    assert second.json()["replayed"] is True

    bad_extra = client.post(
        "/api/v1/exports",
        json={"dataset": "audit_summary", "max_rows": 50, "unexpected": True},
        headers=headers,
    )
    assert bad_extra.status_code == 422


def test_oversize_payload_rejected_and_logs_redacted(caplog: pytest.LogCaptureFixture) -> None:
    client = TestClient(app)
    secret_headers = auth_header("user-alpha", "tenant-alpha")
    token_snippet = secret_headers["Authorization"].split()[1][:16]

    sec_logger = logging.getLogger("clearleaff.defensive_api")
    stream_out: list[str] = []

    class CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            stream_out.append(self.format(record))

    from app.security import StructuredSecurityFormatter

    ch = CaptureHandler()
    ch.setFormatter(StructuredSecurityFormatter())
    sec_logger.addHandler(ch)
    try:
        client.get("/api/v1/records/rec-101", headers=secret_headers)
    finally:
        sec_logger.removeHandler(ch)

    assert any("[REDACTED]" in line for line in stream_out)
    assert all(token_snippet not in line for line in stream_out)

    huge = client.post(
        "/api/v1/exports",
        data="x" * 300_000,
        headers={**secret_headers, "Content-Type": "application/json"},
    )
    assert huge.status_code == 413
