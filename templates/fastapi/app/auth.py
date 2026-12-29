from __future__ import annotations

import hmac
import os
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer_scheme = HTTPBearer(auto_error=False)


def get_jwt_secret() -> str:
    secret = os.environ.get("JWT_SIGNING_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError(
            "JWT_SIGNING_SECRET must be set to at least 32 characters (never rely on a default)."
        )
    return secret


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    user_id: str
    tenant_id: str
    roles: tuple[str, ...]


def mint_synthetic_token(
    user_id: str, tenant_id: str, roles: tuple[str, ...], secret: str
) -> str:
    """Helper used exclusively in local tests and demo fixtures."""
    return jwt.encode(
        {
            "sub": user_id,
            "tenant_id": tenant_id,
            "roles": list(roles),
            "iss": "https://auth.example.com",
            "aud": "api.example.com",
        },
        secret,
        algorithm="HS256",
    )


def require_principal(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthenticatedPrincipal:
    from .metrics import AUTH_FAILURES

    if creds is None or creds.scheme.lower() != "bearer":
        AUTH_FAILURES.labels(reason="missing_token").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="authentication_required",
        )
    try:
        payload = jwt.decode(
            creds.credentials,
            get_jwt_secret(),
            algorithms=["HS256"],
            audience="api.example.com",
            issuer="https://auth.example.com",
        )
    except jwt.PyJWTError:
        AUTH_FAILURES.labels(reason="invalid_token").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_or_expired_token",
        )

    sub = str(payload.get("sub", ""))
    tenant = str(payload.get("tenant_id", ""))
    roles = tuple(str(r) for r in payload.get("roles", ()))
    if not sub or not tenant:
        AUTH_FAILURES.labels(reason="missing_claims").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="incomplete_token_claims",
        )

    principal = AuthenticatedPrincipal(user_id=sub, tenant_id=tenant, roles=roles)
    request.state.principal = principal
    return principal


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
