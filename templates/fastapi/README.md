# FastAPI Defensive Reference Template

Demonstrates server-side tenant isolation (OWASP API1 BOLA defense), HS256 JWT validation via `PyJWT`, account and organization sliding-window rate limits, idempotent state mutations, `X-Correlation-ID` propagation, request body size caps, strict CORS, and redacted JSON logging + low-cardinality Prometheus metrics.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pytest -v
```
